//! Generation-scoped compiler artifacts. Plain MVCC reads and single-statement
//! lock-free upserts; HTTP bodies stream directly to immutable object keys
//! without holding database connections or row locks.
use std::{
    cell::UnsafeCell,
    collections::BTreeSet,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::mpsc;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use sha2::{Digest, Sha256};
use snowstead_cache_types::Compiler;

use crate::{AppState, authz::Resource, cache, error::ApiError, protocol_policy::Admission};

pub const MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Lock-free coalescing flusher for Go/sccache `last_accessed_at` telemetry.
/// Keeps best-effort LRU stamps to at most one database connection.
pub(crate) struct ArtifactAccessMeter {
    tx: mpsc::Sender<(Compiler, String)>,
    rx: UnsafeCell<Option<mpsc::Receiver<(Compiler, String)>>>,
    started: AtomicBool,
}

// SAFETY: `rx` is only ever taken once by the single winner of
// `started.compare_exchange(false, true, AcqRel, Acquire)`.
unsafe impl Sync for ArtifactAccessMeter {}

impl Default for ArtifactAccessMeter {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(4096);
        Self {
            tx,
            rx: UnsafeCell::new(Some(rx)),
            started: AtomicBool::new(false),
        }
    }
}

impl ArtifactAccessMeter {
    pub(crate) fn record(&self, state: &AppState, product: Compiler, id: String) {
        let _ = self.tx.try_send((product, id));
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: We won the one-time `started` transition.
            let rx = unsafe { (*self.rx.get()).take() };
            if let Some(rx) = rx {
                let owned = state.clone();
                state.tasks.spawn(async move {
                    drain_artifact_accesses(owned, rx).await;
                });
            }
        }
    }
}

async fn flush_artifact_accesses(
    pool: &sqlx::PgPool,
    go_ids: Vec<String>,
    sccache_ids: Vec<String>,
) {
    if !go_ids.is_empty()
        && sqlx::query(
            "UPDATE go_entries \
             SET last_accessed_at = NOW() \
             WHERE id = ANY($1::text[]) \
                 AND (last_accessed_at IS NULL OR last_accessed_at < NOW() - INTERVAL '5 minutes')",
        )
        .bind(&go_ids)
        .execute(pool)
        .await
        .is_err()
    {
        tracing::warn!("Recording compiler access failed");
    }
    if !sccache_ids.is_empty()
        && sqlx::query(
            "UPDATE sccache_entries \
             SET last_accessed_at = NOW() \
             WHERE id = ANY($1::text[]) \
                 AND (last_accessed_at IS NULL OR last_accessed_at < NOW() - INTERVAL '5 minutes')",
        )
        .bind(&sccache_ids)
        .execute(pool)
        .await
        .is_err()
    {
        tracing::warn!("Recording compiler access failed");
    }
}

async fn drain_artifact_accesses(state: AppState, mut rx: mpsc::Receiver<(Compiler, String)>) {
    let stop = state.shutdown_token();
    loop {
        let first = tokio::select! {
            biased;
            item = rx.recv() => match item {
                Some(pair) => pair,
                None => break,
            },
            _ = stop.cancelled() => {
                if let Ok(pair) = rx.try_recv() {
                    let mut go = BTreeSet::new();
                    let mut sccache = BTreeSet::new();
                    for (product, id) in std::iter::once(pair).chain(std::iter::from_fn(|| rx.try_recv().ok())) {
                        match product {
                            Compiler::Go => { go.insert(id); }
                            Compiler::Sccache => { sccache.insert(id); }
                        }
                    }
                    flush_artifact_accesses(&state.pool, go.into_iter().collect(), sccache.into_iter().collect()).await;
                }
                break;
            }
        };
        let mut go = BTreeSet::new();
        let mut sccache = BTreeSet::new();
        for (product, id) in
            std::iter::once(first).chain(std::iter::from_fn(|| rx.try_recv().ok()))
        {
            match product {
                Compiler::Go => {
                    go.insert(id);
                }
                Compiler::Sccache => {
                    sccache.insert(id);
                }
            }
        }
        flush_artifact_accesses(
            &state.pool,
            go.into_iter().collect(),
            sccache.into_iter().collect(),
        )
        .await;
    }
}

#[derive(Clone)]
pub struct Target {
    pub cache_id: i32,
    pub org: String,
    pub public: bool,
    pub generation: String,
    pub created_at: DateTime<Utc>,
    action: String,
    private_caches: bool,
    storage_limit: Option<i64>,
}

#[derive(Clone, sqlx::FromRow)]
struct Entry {
    id: String,
    r2_key: String,
    size: i64,
    output: Option<String>,
    stored_at: Option<DateTime<Utc>>,
    uploaded_at: Option<DateTime<Utc>>,
    expires_at: DateTime<Utc>,
    access_due: bool,
}

/// Explicit lifecycle phase of a compiler artifact row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ArtifactPhase {
    Reserved,
    Stored(DateTime<Utc>),
    Published(DateTime<Utc>),
}

impl Entry {
    fn phase(&self) -> ArtifactPhase {
        match (self.stored_at, self.uploaded_at) {
            (_, Some(at)) => ArtifactPhase::Published(at),
            (Some(at), None) => ArtifactPhase::Stored(at),
            (None, None) => ArtifactPhase::Reserved,
        }
    }
}

#[derive(sqlx::FromRow)]
struct LookupRow {
    cache_id: i32,
    org: String,
    public: bool,
    generation: String,
    created_at: DateTime<Utc>,
    private_caches: bool,
    storage_limit: Option<i64>,
    entry_id: Option<String>,
    entry_r2_key: Option<String>,
    entry_size: Option<i64>,
    entry_output: Option<String>,
    entry_stored_at: Option<DateTime<Utc>>,
    entry_uploaded_at: Option<DateTime<Utc>>,
    entry_expires_at: Option<DateTime<Utc>>,
    entry_access_due: Option<bool>,
}

impl LookupRow {
    fn into_parts(self, action: String) -> (Target, Option<Entry>) {
        let target = Target {
            cache_id: self.cache_id,
            org: self.org,
            public: self.public,
            generation: self.generation,
            created_at: self.created_at,
            action,
            private_caches: self.private_caches,
            storage_limit: self.storage_limit,
        };
        let entry = match (
            self.entry_id,
            self.entry_r2_key,
            self.entry_size,
            self.entry_expires_at,
        ) {
            (Some(id), Some(r2_key), Some(size), Some(expires_at)) => Some(Entry {
                id,
                r2_key,
                size,
                output: self.entry_output,
                stored_at: self.entry_stored_at,
                uploaded_at: self.entry_uploaded_at,
                expires_at,
                access_due: self.entry_access_due.unwrap_or(false),
            }),
            _ => None,
        };
        (target, entry)
    }
}

fn is_fk_violation(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .is_some_and(|db| db.code().as_deref() == Some("23503"))
}

fn error(status: StatusCode, message: &str) -> ApiError {
    ApiError::new(status, message)
}

fn busy(message: &str) -> ApiError {
    error(StatusCode::SERVICE_UNAVAILABLE, message)
        .header(header::RETRY_AFTER, HeaderValue::from_static("1"))
}

const PRIVATE_REFUSED: &str = "this org does not allow private caches: its private caches keep serving their paths, but take no pushes, and no new ones can be made";

/// One authorized request against a compiler cache. Holding it keeps the
/// request's place in its organization's admission lane.
pub struct Access {
    pub target: Target,
    product: Compiler,
    entry: Option<Entry>,
    _admission: Option<Admission>,
}

impl Access {
    pub async fn download(&self, state: &AppState, head: bool) -> Result<Response, ApiError> {
        download(state, &self.target, self.entry.as_ref(), head, self.product).await
    }

    pub async fn upload(
        &self,
        state: &AppState,
        size: u64,
        output: Option<&str>,
        body: Body,
    ) -> Result<Response, ApiError> {
        let target = &self.target;
        upload(
            state,
            target,
            self.entry.as_ref(),
            self.product,
            &target.action,
            size,
            output,
            body,
        )
        .await
    }
}

/// The shared entry to a compiler cache, after the protocol has parsed its
/// own grammar: admission, combined cache+entry lookup, then authorization.
pub async fn open(
    state: &AppState,
    product: Compiler,
    slug: &str,
    name: &str,
    action: &str,
    headers: &HeaderMap,
    write: bool,
) -> Result<Access, ApiError> {
    // Bound both lanes before metadata SQL. Callers hold this through uploads,
    // but not through a returned download body. Go's client turns its remote
    // off for the rest of a build on 429, so only sccache queues.
    let admission = match product {
        Compiler::Sccache => Some(state.protocol_limits.admit_sccache(slug, write).await?),
        Compiler::Go => None,
    };
    let (target, entry) = lookup(state, slug, name, product, action, write)
        .await?
        .ok_or_else(cache::not_found)?;
    cache::authorize_protocol(
        state,
        headers,
        product.protocol(),
        &Resource::cache(&target.org, target.cache_id, name),
        target.public,
        write,
    )
    .await?;
    Ok(Access {
        target,
        product,
        entry,
        _admission: admission,
    })
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn lookup(
    state: &AppState,
    slug: &str,
    name: &str,
    product: Compiler,
    action: &str,
    write: bool,
) -> Result<Option<(Target, Option<Entry>)>, ApiError> {
    let sql = match product {
        Compiler::Go => {
            r#"
            SELECT
                c.id AS cache_id,
                c.org_id AS org,
                c.is_public AS public,
                c.go_generation AS generation,
                c.created_at,
                o.private_caches,
                o.storage_limit,
                e.id AS entry_id,
                e.r2_key AS entry_r2_key,
                e.size AS entry_size,
                e.output AS entry_output,
                e.stored_at AS entry_stored_at,
                e.uploaded_at AS entry_uploaded_at,
                e.expires_at AS entry_expires_at,
                (e.last_accessed_at IS NULL OR e.last_accessed_at < NOW() - INTERVAL '5 minutes') AS entry_access_due
            FROM caches c
            JOIN orgs o ON o.id = c.org_id
            LEFT JOIN go_entries e ON $3 <> ''
                AND e.cache_id = c.id
                AND e.generation = c.go_generation
                AND e.action = $3
                AND e.expires_at > NOW()
                AND ($4 OR e.uploaded_at IS NOT NULL)
            WHERE o.slug = $1
                AND c.name = $2
                AND EXISTS (
                    SELECT 1
                    FROM cache_protocols p
                    WHERE p.cache_id = c.id
                        AND p.protocol = 'go'
                )
            "#
        }
        Compiler::Sccache => {
            r#"
            SELECT
                c.id AS cache_id,
                c.org_id AS org,
                c.is_public AS public,
                c.sccache_generation AS generation,
                c.created_at,
                o.private_caches,
                o.storage_limit,
                e.id AS entry_id,
                e.r2_key AS entry_r2_key,
                e.size AS entry_size,
                NULL::text AS entry_output,
                e.stored_at AS entry_stored_at,
                e.uploaded_at AS entry_uploaded_at,
                e.expires_at AS entry_expires_at,
                (e.last_accessed_at IS NULL OR e.last_accessed_at < NOW() - INTERVAL '5 minutes') AS entry_access_due
            FROM caches c
            JOIN orgs o ON o.id = c.org_id
            LEFT JOIN sccache_entries e ON $3 <> ''
                AND e.cache_id = c.id
                AND e.generation = c.sccache_generation
                AND e.action = $3
                AND e.expires_at > NOW()
                AND ($4 OR e.uploaded_at IS NOT NULL)
            WHERE o.slug = $1
                AND c.name = $2
                AND EXISTS (
                    SELECT 1
                    FROM cache_protocols p
                    WHERE p.cache_id = c.id
                        AND p.protocol = 'sccache'
                )
            "#
        }
    };
    let row = sqlx::query_as::<_, LookupRow>(sql)
        .bind(slug)
        .bind(name)
        .bind(action)
        .bind(write)
        .fetch_optional(&state.pool)
        .await?;
    Ok(row.map(|row| row.into_parts(action.to_owned())))
}

/// Best-effort asynchronous LRU timestamp update, coalesced onto one
/// background flusher so compiler read bursts never starve the database pool.
fn record_access(state: &AppState, product: Compiler, id: String) {
    state.artifact_accesses.record(state, product, id);
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn download(
    state: &AppState,
    target: &Target,
    entry: Option<&Entry>,
    head: bool,
    product: Compiler,
) -> Result<Response, ApiError> {
    let entry = entry.ok_or_else(|| error(StatusCode::NOT_FOUND, "Not Found"))?;
    if entry.expires_at <= Utc::now() {
        return Err(error(StatusCode::NOT_FOUND, "Not Found"));
    }
    // Compiler artifacts always live in the private bucket, including artifacts
    // belonging to public caches. Only the protocol serves them after its access checks.
    let (metadata, stream) = if head {
        state
            .storage
            .head(true, &entry.r2_key)
            .await
            .map(|metadata| (metadata, None))
    } else {
        state
            .storage
            .open_stream(true, &entry.r2_key)
            .await
            .map(|object| (object.metadata, Some(object.stream)))
    }
    .map_err(|e| {
        error(
            if e.kind() == std::io::ErrorKind::NotFound {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            },
            if e.kind() == std::io::ErrorKind::NotFound {
                "Not Found"
            } else {
                "Internal error"
            },
        )
    })?;
    if metadata.size != entry.size as u64 {
        return Err(error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error"));
    }
    if entry.expires_at <= Utc::now() {
        return Err(error(StatusCode::NOT_FOUND, "Not Found"));
    }
    if !head {
        state.bandwidth.record(
            state,
            &target.org,
            target.cache_id,
            product.as_str(),
            entry.size as u64,
        );
    }
    if entry.access_due {
        record_access(state, product, entry.id.clone());
    }
    let body = stream.map_or_else(Body::empty, |stream| {
        Body::from_stream(crate::profile_stream!(
            stream,
            label = "artifacts.download_body"
        ))
    });
    let mut response = (
        [
            ("content-type", "application/octet-stream"),
            ("cache-control", "no-store"),
            ("cloudflare-cdn-cache-control", "no-store"),
            ("x-snowstead-cache", "MISS"),
            ("content-length", &entry.size.to_string()),
            ("etag", &format!("\"{}\"", entry.id)),
        ],
        body,
    )
        .into_response();
    if let Some(output) = &entry.output {
        response.headers_mut().insert(
            "x-snowstead-output-id",
            HeaderValue::from_str(output)
                .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Invalid stored output"))?,
        );
    }
    Ok(response)
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn consume_hash(body: Body, size: u64) -> Result<String, ApiError> {
    let stream = crate::profile_stream!(body.into_data_stream(), label = "artifacts.consume_body");
    futures_util::pin_mut!(stream);
    let mut count = 0u64;
    let mut hash = Sha256::new();
    while let Some(bytes) = stream.next().await {
        let bytes = bytes.map_err(|_| error(StatusCode::BAD_REQUEST, "Content length mismatch"))?;
        count = count.saturating_add(bytes.len() as u64);
        if count > size {
            return Err(error(StatusCode::BAD_REQUEST, "Content length mismatch"));
        }
        crate::profile_block!("artifacts.consume_hash", hash.update(&bytes));
    }
    if count != size {
        return Err(error(StatusCode::BAD_REQUEST, "Content length mismatch"));
    }
    Ok(hex::encode(hash.finalize()))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn consume(body: Body, size: u64) -> Result<(), ApiError> {
    let stream = crate::profile_stream!(body.into_data_stream(), label = "artifacts.consume_body");
    futures_util::pin_mut!(stream);
    let mut count = 0u64;
    while let Some(bytes) = stream.next().await {
        let bytes = bytes.map_err(|_| error(StatusCode::BAD_REQUEST, "Content length mismatch"))?;
        count = count.saturating_add(bytes.len() as u64);
        if count > size {
            return Err(error(StatusCode::BAD_REQUEST, "Content length mismatch"));
        }
    }
    if count != size {
        return Err(error(StatusCode::BAD_REQUEST, "Content length mismatch"));
    }
    Ok(())
}

async fn consume_checked(body: Body, size: u64, output: Option<&str>) -> Result<(), ApiError> {
    match output {
        Some(expected) => {
            let digest = consume_hash(body, size).await?;
            if digest != expected {
                return Err(error(StatusCode::BAD_REQUEST, "Artifact checksum mismatch"));
            }
            Ok(())
        }
        None => consume(body, size).await,
    }
}

#[derive(sqlx::FromRow)]
struct CommitResult {
    inserted_id: Option<String>,
    policy_public: Option<bool>,
    policy_private_caches: Option<bool>,
}

struct Transfer {
    id: String,
    key: String,
    stored_at: DateTime<Utc>,
}

fn check_policy_failure(result: &CommitResult) -> Option<ApiError> {
    match (result.policy_public, result.policy_private_caches) {
        (None, _) => Some(busy("Cache changed; retry")),
        (Some(false), Some(false)) => Some(error(StatusCode::FORBIDDEN, PRIVATE_REFUSED)),
        _ => None,
    }
}

async fn fetch_entry_by_action(
    state: &AppState,
    target: &Target,
    product: Compiler,
) -> Result<Option<Entry>, ApiError> {
    let sql = match product {
        Compiler::Go => {
            r#"
            SELECT
                e.id,
                e.r2_key,
                e.size,
                e.output,
                e.stored_at,
                e.uploaded_at,
                e.expires_at,
                (e.last_accessed_at IS NULL OR e.last_accessed_at < NOW() - INTERVAL '5 minutes') AS access_due
            FROM go_entries e
            WHERE e.cache_id = $1
                AND e.generation = $2
                AND e.action = $3
            "#
        }
        Compiler::Sccache => {
            r#"
            SELECT
                e.id,
                e.r2_key,
                e.size,
                NULL::text AS output,
                e.stored_at,
                e.uploaded_at,
                e.expires_at,
                (e.last_accessed_at IS NULL OR e.last_accessed_at < NOW() - INTERVAL '5 minutes') AS access_due
            FROM sccache_entries e
            WHERE e.cache_id = $1
                AND e.generation = $2
                AND e.action = $3
            "#
        }
    };
    Ok(sqlx::query_as::<_, Entry>(sql)
        .bind(target.cache_id)
        .bind(&target.generation)
        .bind(&target.action)
        .fetch_optional(&state.pool)
        .await?)
}

async fn publish_existing(
    state: &AppState,
    target: &Target,
    product: Compiler,
    entry_id: &str,
    stored_at: DateTime<Utc>,
) -> Result<Response, ApiError> {
    let sql = match product {
        Compiler::Go => {
            r#"
            WITH policy AS (
                SELECT c.id, c.is_public, o.private_caches
                FROM caches c
                JOIN orgs o ON o.id = c.org_id
                WHERE c.id = $2
                    AND c.org_id = $5
                    AND c.go_generation = $3
                    AND EXISTS (
                        SELECT 1
                        FROM cache_protocols p
                        WHERE p.cache_id = c.id
                            AND p.protocol = 'go'
                    )
            ),
            updated AS (
                UPDATE go_entries e
                SET
                    stored_at = COALESCE(e.stored_at, $4),
                    uploaded_at = COALESCE(e.uploaded_at, COALESCE(e.stored_at, $4)),
                    expires_at = CASE
                        WHEN e.uploaded_at IS NULL THEN COALESCE(e.stored_at, $4) + INTERVAL '7 days'
                        ELSE e.expires_at
                    END
                FROM policy p
                WHERE e.id = $1
                    AND e.cache_id = p.id
                    AND e.generation = $3
                    AND e.expires_at > NOW()
                    AND (p.is_public OR p.private_caches)
                RETURNING e.id
            )
            SELECT
                (SELECT id FROM updated) AS inserted_id,
                (SELECT is_public FROM policy) AS policy_public,
                (SELECT private_caches FROM policy) AS policy_private_caches
            "#
        }
        Compiler::Sccache => {
            r#"
            WITH policy AS (
                SELECT c.id, c.is_public, o.private_caches
                FROM caches c
                JOIN orgs o ON o.id = c.org_id
                WHERE c.id = $2
                    AND c.org_id = $5
                    AND c.sccache_generation = $3
                    AND EXISTS (
                        SELECT 1
                        FROM cache_protocols p
                        WHERE p.cache_id = c.id
                            AND p.protocol = 'sccache'
                    )
            ),
            updated AS (
                UPDATE sccache_entries e
                SET
                    stored_at = COALESCE(e.stored_at, $4),
                    uploaded_at = COALESCE(e.uploaded_at, COALESCE(e.stored_at, $4)),
                    expires_at = CASE
                        WHEN e.uploaded_at IS NULL THEN COALESCE(e.stored_at, $4) + INTERVAL '7 days'
                        ELSE e.expires_at
                    END
                FROM policy p
                WHERE e.id = $1
                    AND e.cache_id = p.id
                    AND e.generation = $3
                    AND e.expires_at > NOW()
                    AND (p.is_public OR p.private_caches)
                RETURNING e.id
            )
            SELECT
                (SELECT id FROM updated) AS inserted_id,
                (SELECT is_public FROM policy) AS policy_public,
                (SELECT private_caches FROM policy) AS policy_private_caches
            "#
        }
    };
    let result = match sqlx::query_as::<_, CommitResult>(sql)
        .bind(entry_id)
        .bind(target.cache_id)
        .bind(&target.generation)
        .bind(stored_at)
        .bind(&target.org)
        .fetch_one(&state.pool)
        .await
    {
        Ok(result) => result,
        Err(err) if is_fk_violation(&err) => {
            return Err(error(StatusCode::NOT_FOUND, "Not Found"));
        }
        Err(err) => return Err(err.into()),
    };
    if result.inserted_id.is_some() {
        state.evictions.request(&target.org);
        return Ok((StatusCode::NO_CONTENT, [("cache-control", "no-store")]).into_response());
    }
    if let Some(err) = check_policy_failure(&result) {
        return Err(err);
    }
    Err(busy("Upload expired; retry"))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn commit_upload(
    state: &AppState,
    target: &Target,
    product: Compiler,
    transfer: Transfer,
    size: i64,
    output: Option<String>,
) -> Result<Response, ApiError> {
    for _ in 0..3 {
        let query_result = match product {
            Compiler::Go => {
                sqlx::query_as::<_, CommitResult>(
                    r#"
                    WITH policy AS (
                        SELECT c.id, c.is_public, o.private_caches
                        FROM caches c
                        JOIN orgs o ON o.id = c.org_id
                        WHERE c.id = $2
                            AND c.org_id = $8
                            AND c.go_generation = $3
                            AND EXISTS (
                                SELECT 1
                                FROM cache_protocols p
                                WHERE p.cache_id = c.id
                                    AND p.protocol = 'go'
                            )
                    ),
                    inserted AS (
                        INSERT INTO go_entries (
                            id,
                            cache_id,
                            generation,
                            action,
                            r2_key,
                            size,
                            output,
                            stored_at,
                            uploaded_at,
                            expires_at
                        )
                        SELECT
                            $1,
                            p.id,
                            $3,
                            $4,
                            $5,
                            $6,
                            $7,
                            $9,
                            $9,
                            $9 + INTERVAL '7 days'
                        FROM policy p
                        WHERE p.is_public OR p.private_caches
                        ON CONFLICT (cache_id, generation, action) DO NOTHING
                        RETURNING id
                    )
                    SELECT
                        (SELECT id FROM inserted) AS inserted_id,
                        (SELECT is_public FROM policy) AS policy_public,
                        (SELECT private_caches FROM policy) AS policy_private_caches
                    "#,
                )
                .bind(&transfer.id)
                .bind(target.cache_id)
                .bind(&target.generation)
                .bind(&target.action)
                .bind(&transfer.key)
                .bind(size)
                .bind(output.as_deref().unwrap_or_default())
                .bind(&target.org)
                .bind(transfer.stored_at)
                .fetch_one(&state.pool)
                .await
            }
            Compiler::Sccache => {
                sqlx::query_as::<_, CommitResult>(
                    r#"
                    WITH policy AS (
                        SELECT c.id, c.is_public, o.private_caches
                        FROM caches c
                        JOIN orgs o ON o.id = c.org_id
                        WHERE c.id = $2
                            AND c.org_id = $7
                            AND c.sccache_generation = $3
                            AND EXISTS (
                                SELECT 1
                                FROM cache_protocols p
                                WHERE p.cache_id = c.id
                                    AND p.protocol = 'sccache'
                            )
                    ),
                    inserted AS (
                        INSERT INTO sccache_entries (
                            id,
                            cache_id,
                            generation,
                            action,
                            r2_key,
                            size,
                            stored_at,
                            uploaded_at,
                            expires_at
                        )
                        SELECT
                            $1,
                            p.id,
                            $3,
                            $4,
                            $5,
                            $6,
                            $8,
                            $8,
                            $8 + INTERVAL '7 days'
                        FROM policy p
                        WHERE p.is_public OR p.private_caches
                        ON CONFLICT (cache_id, generation, action) DO NOTHING
                        RETURNING id
                    )
                    SELECT
                        (SELECT id FROM inserted) AS inserted_id,
                        (SELECT is_public FROM policy) AS policy_public,
                        (SELECT private_caches FROM policy) AS policy_private_caches
                    "#,
                )
                .bind(&transfer.id)
                .bind(target.cache_id)
                .bind(&target.generation)
                .bind(&target.action)
                .bind(&transfer.key)
                .bind(size)
                .bind(&target.org)
                .bind(transfer.stored_at)
                .fetch_one(&state.pool)
                .await
            }
        };

        let result = match query_result {
            Ok(result) => result,
            Err(err) if is_fk_violation(&err) => {
                let _ = state.storage.delete(true, &transfer.key).await;
                return Err(error(StatusCode::NOT_FOUND, "Not Found"));
            }
            Err(err) => {
                let _ = state.storage.delete(true, &transfer.key).await;
                return Err(err.into());
            }
        };

        if result.inserted_id.is_some() {
            // Post-commit OCC generation check: if a concurrent cache reset
            // bumped the generation after our statement snapshot and missed
            // this row in its eviction trigger, retract the stale row cleanly.
            let retract_sql = match product {
                Compiler::Go => {
                    "DELETE FROM go_entries e \
                     WHERE e.id = $1 \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM caches c \
                             WHERE c.id = $2 AND c.go_generation = $3 \
                         ) \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM eviction_logs l \
                             WHERE l.cache_id = $2 AND l.product = 'go' AND l.key = $4 \
                         )"
                }
                Compiler::Sccache => {
                    "DELETE FROM sccache_entries e \
                     WHERE e.id = $1 \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM caches c \
                             WHERE c.id = $2 AND c.sccache_generation = $3 \
                         ) \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM eviction_logs l \
                             WHERE l.cache_id = $2 AND l.product = 'sccache' AND l.key = $4 \
                         )"
                }
            };
            let retracted = sqlx::query(retract_sql)
                .bind(&transfer.id)
                .bind(target.cache_id)
                .bind(&target.generation)
                .bind(&target.action)
                .execute(&state.pool)
                .await?
                .rows_affected();
            if retracted > 0 {
                let _ = state.storage.delete(true, &transfer.key).await;
                return Err(error(StatusCode::CONFLICT, "Cache changed; retry"));
            }
            // Publication never checks quota. Eviction follows the commit.
            state.evictions.request(&target.org);
            return Ok((StatusCode::CREATED, [("cache-control", "no-store")]).into_response());
        }

        if let Some(err) = check_policy_failure(&result) {
            let _ = state.storage.delete(true, &transfer.key).await;
            return Err(err);
        }

        let Some(existing) = fetch_entry_by_action(state, target, product).await? else {
            continue;
        };

        if existing.expires_at <= Utc::now() {
            let detach_sql = match product {
                Compiler::Go => {
                    "UPDATE go_entries SET cache_id = NULL WHERE id = $1 AND expires_at <= NOW()"
                }
                Compiler::Sccache => {
                    "UPDATE sccache_entries SET cache_id = NULL WHERE id = $1 AND expires_at <= NOW()"
                }
            };
            sqlx::query(detach_sql)
                .bind(&existing.id)
                .execute(&state.pool)
                .await?;
            continue;
        }

        match existing.phase() {
            ArtifactPhase::Reserved => {
                let adopted = match product {
                    Compiler::Go => sqlx::query(
                        "UPDATE go_entries \
                             SET r2_key = $2, \
                                 stored_at = $3, \
                                 uploaded_at = $3, \
                                 expires_at = $3 + INTERVAL '7 days', \
                                 size = $4, \
                                 output = $5 \
                             WHERE id = $1 \
                                 AND cache_id = $6 \
                                 AND generation = $7 \
                                 AND stored_at IS NULL \
                                 AND uploaded_at IS NULL \
                                 AND expires_at > NOW()",
                    )
                    .bind(&existing.id)
                    .bind(&transfer.key)
                    .bind(transfer.stored_at)
                    .bind(size)
                    .bind(output.as_deref().unwrap_or_default())
                    .bind(target.cache_id)
                    .bind(&target.generation)
                    .execute(&state.pool)
                    .await?
                    .rows_affected(),
                    Compiler::Sccache => sqlx::query(
                        "UPDATE sccache_entries \
                             SET r2_key = $2, \
                                 stored_at = $3, \
                                 uploaded_at = $3, \
                                 expires_at = $3 + INTERVAL '7 days', \
                                 size = $4 \
                             WHERE id = $1 \
                                 AND cache_id = $5 \
                                 AND generation = $6 \
                                 AND stored_at IS NULL \
                                 AND uploaded_at IS NULL \
                                 AND expires_at > NOW()",
                    )
                    .bind(&existing.id)
                    .bind(&transfer.key)
                    .bind(transfer.stored_at)
                    .bind(size)
                    .bind(target.cache_id)
                    .bind(&target.generation)
                    .execute(&state.pool)
                    .await?
                    .rows_affected(),
                };
                if adopted == 1 {
                    state.evictions.request(&target.org);
                    return Ok(
                        (StatusCode::CREATED, [("cache-control", "no-store")]).into_response()
                    );
                }
                continue;
            }
            phase @ (ArtifactPhase::Stored(_) | ArtifactPhase::Published(_)) => {
                if transfer.key != existing.r2_key {
                    let _ = state.storage.delete(true, &transfer.key).await;
                }
                match product {
                    Compiler::Go => {
                        if existing.size != size || existing.output != output {
                            return Err(error(
                                StatusCode::CONFLICT,
                                "Action already has a different output",
                            ));
                        }
                    }
                    Compiler::Sccache => {
                        if !matches!(phase, ArtifactPhase::Published(_)) && existing.size != size {
                            return Err(error(StatusCode::CONFLICT, "Upload in progress; retry"));
                        }
                    }
                }
                if let ArtifactPhase::Stored(stored_at) = phase {
                    let _ = publish_existing(state, target, product, &existing.id, stored_at).await;
                }
                return Ok(
                    (StatusCode::NO_CONTENT, [("cache-control", "no-store")]).into_response()
                );
            }
        }
    }

    let _ = state.storage.delete(true, &transfer.key).await;
    Err(busy("Upload changed; retry"))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
#[allow(clippy::too_many_arguments)]
async fn upload(
    state: &AppState,
    target: &Target,
    existing: Option<&Entry>,
    product: Compiler,
    action: &str,
    size: u64,
    output: Option<&str>,
    body: Body,
) -> Result<Response, ApiError> {
    if !target.public && !target.private_caches {
        return Err(error(StatusCode::FORBIDDEN, PRIVATE_REFUSED));
    }

    // Fast path for already-published or legacy stored/reserved entries.
    if let Some(entry) = existing {
        match entry.phase() {
            ArtifactPhase::Published(_) => {
                consume_checked(body, size, output).await?;
                if product == Compiler::Go
                    && (entry.output.as_deref() != output || entry.size != size as i64)
                {
                    return Err(error(
                        StatusCode::CONFLICT,
                        "Action already has a different output",
                    ));
                }
                return Ok(
                    (StatusCode::NO_CONTENT, [("cache-control", "no-store")]).into_response()
                );
            }
            ArtifactPhase::Stored(stored_at) => {
                match product {
                    Compiler::Go => {
                        consume_checked(body, size, output).await?;
                        if entry.output.as_deref() != output || entry.size != size as i64 {
                            return Err(error(
                                StatusCode::CONFLICT,
                                "Action already has a different output",
                            ));
                        }
                    }
                    Compiler::Sccache => {
                        if entry.size != size as i64 {
                            return Err(error(StatusCode::CONFLICT, "Upload in progress; retry"));
                        }
                        consume(body, size).await?;
                    }
                }
                let owned = state.clone();
                let target = target.clone();
                let entry_id = entry.id.clone();
                return state
                    .tasks
                    .spawn(crate::profile_future!(
                        async move {
                            publish_existing(&owned, &target, product, &entry_id, stored_at).await
                        },
                        label = "artifacts.publication"
                    ))
                    .await
                    .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Publication failed"))?;
            }
            ArtifactPhase::Reserved => {
                // Only reached for pre-migration / legacy rows that already exist in DB.
                // Never executed on new uploads.
                match state.storage.head(true, &entry.r2_key).await {
                    Ok(metadata) => {
                        match product {
                            Compiler::Go => {
                                consume_checked(body, size, output).await?;
                                if entry.output.as_deref() != output || entry.size != size as i64 {
                                    return Err(error(
                                        StatusCode::CONFLICT,
                                        "Action already has a different output",
                                    ));
                                }
                            }
                            Compiler::Sccache => {
                                if entry.size != size as i64 {
                                    return Err(error(
                                        StatusCode::CONFLICT,
                                        "Upload in progress; retry",
                                    ));
                                }
                                consume(body, size).await?;
                            }
                        }
                        let owned = state.clone();
                        let target = target.clone();
                        let entry_id = entry.id.clone();
                        let stored_at = metadata.last_modified;
                        return state
                            .tasks
                            .spawn(crate::profile_future!(
                                async move {
                                    publish_existing(&owned, &target, product, &entry_id, stored_at)
                                        .await
                                },
                                label = "artifacts.publication"
                            ))
                            .await
                            .map_err(|_| {
                                error(StatusCode::INTERNAL_SERVER_ERROR, "Publication failed")
                            })?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        return Err(error(StatusCode::INTERNAL_SERVER_ERROR, "Internal error"));
                    }
                }
            }
        }
    }

    // New upload: enforce retained capacity without taking row locks.
    if let Some(limit) = target.storage_limit {
        if size > limit as u64 {
            return Err(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Artifact exceeds retained capacity",
            ));
        }
        let mut tx = crate::db::begin(state).await?;
        crate::capacity::admit_upload(state, &mut tx, &target.org, limit).await?;
        drop(tx);
    }

    let id = uuid::Uuid::now_v7().to_string();
    let key = format!(
        "{}/{}/{}/{action}/{id}",
        product.as_str(),
        target.cache_id,
        target.generation
    );
    let length = || error(StatusCode::BAD_REQUEST, "Content length mismatch");

    match output {
        Some(expected) => {
            let digest = match state.storage.write_body(true, &key, body, size).await {
                Ok(hash) => hash,
                Err(e) => {
                    return Err(if e.status == StatusCode::BAD_REQUEST {
                        length()
                    } else {
                        e
                    });
                }
            };
            if digest != expected {
                let _ = state.storage.delete(true, &key).await;
                return Err(error(StatusCode::BAD_REQUEST, "Artifact checksum mismatch"));
            }
        }
        None => {
            if let Err(e) = state
                .storage
                .write_body_unhashed(true, &key, body, size)
                .await
            {
                return Err(if e.status == StatusCode::BAD_REQUEST {
                    length()
                } else {
                    e
                });
            }
        }
    }

    let transfer = Transfer {
        id,
        key,
        stored_at: Utc::now(),
    };

    // Publication is tracked independently of the client connection and drained
    // on shutdown. Cancellation cannot remove a source after SQL commits it.
    let owned = state.clone();
    let target = target.clone();
    let owned_output = output.map(str::to_owned);
    state
        .tasks
        .spawn(crate::profile_future!(
            async move {
                commit_upload(
                    &owned,
                    &target,
                    product,
                    transfer,
                    size as i64,
                    owned_output,
                )
                .await
            },
            label = "artifacts.publication"
        ))
        .await
        .map_err(|_| error(StatusCode::INTERNAL_SERVER_ERROR, "Publication failed"))?
}
