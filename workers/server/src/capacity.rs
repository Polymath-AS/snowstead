//! Retained capacity is logical, across all three products, and eventually
//! consistent. Publication never checks or evicts: it commits and wakes the
//! evictor, which brings an organization back under its limit in its own
//! bounded transactions. A brief overshoot is expected. From 110% of the limit
//! a new upload is asked to retry while eviction catches up; it is refused
//! outright once usage reaches the limit while protected paths alone fill it.
//! Physical orphan reclamation is separate.
use std::{
    collections::{BTreeSet, HashMap},
    sync::atomic::{AtomicPtr, Ordering},
    time::Duration,
};

use axum::http::{HeaderValue, StatusCode, header};
use snowstead_cache_types::{Compiler, Entry};
use sqlx::PgConnection;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::{
    AppState,
    db::{self, Transaction},
    error::ApiError,
};

const WAKE_CAPACITY: usize = 4096;

/// Organizations waiting for the evictor. Requests are lock-free and never
/// block: without a running worker they drop once the bounded channel is full,
/// and the consumer task coalesces per organization.
pub(crate) struct Wakes {
    tx: mpsc::Sender<String>,
    rx: AtomicPtr<mpsc::Receiver<String>>,
}

impl Default for Wakes {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(WAKE_CAPACITY);
        Self {
            tx,
            rx: AtomicPtr::new(Box::into_raw(Box::new(rx))),
        }
    }
}

impl Drop for Wakes {
    fn drop(&mut self) {
        let ptr = *self.rx.get_mut();
        if !ptr.is_null() {
            // SAFETY: `ptr` was allocated with `Box::into_raw` in `Default::default`
            // and was never taken by `take_receiver`.
            unsafe { drop(Box::from_raw(ptr)) };
        }
    }
}

impl Wakes {
    /// Call after a commit which may have raised retained usage.
    pub(crate) fn request(&self, org: &str) {
        let _ = self.tx.try_send(org.to_owned());
    }

    fn take_receiver(&self) -> Option<mpsc::Receiver<String>> {
        let ptr = self.rx.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `ptr` was allocated with `Box::into_raw` in `Default::default`
            // and `swap` ensures at most one caller takes ownership.
            Some(*unsafe { Box::from_raw(ptr) })
        }
    }
}

/// Evict woken organizations promptly, and every `period` those a wake missed:
/// a limit lowered by management, another instance's publication, or a pass
/// that failed. Shutdown interrupts between passes, never inside a transaction.
pub async fn run(state: AppState, stopped: CancellationToken, period: Duration) {
    let mut rx = state.evictions.take_receiver();
    let mut interval = tokio::time::interval(period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut pending = BTreeSet::new();
    loop {
        if pending.is_empty() {
            tokio::select! {
                _ = stopped.cancelled() => break,
                msg = async {
                    match rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Some(org) = msg {
                        pending.insert(org);
                    }
                }
                _ = interval.tick() => {
                    match over_limit(&state.pool, None).await {
                        Ok(orgs) => pending.extend(orgs),
                        Err(_) => tracing::warn!("Capacity scan failed; retried on the next tick"),
                    }
                }
            }
        }
        if let Some(rx) = rx.as_mut() {
            while let Ok(org) = rx.try_recv() {
                pending.insert(org);
            }
        }
        for org in std::mem::take(&mut pending) {
            if stopped.is_cancelled() {
                break;
            }
            if evict_until(&state, &org, &stopped).await.is_err() {
                tracing::warn!("Capacity eviction failed; retried on the next wake or tick");
            }
        }
    }
}

/// Organizations whose retained usage exceeds their limit, or only `org`.
/// Unlocked and therefore a hint: each eviction pass recomputes under its
/// lease.
async fn over_limit(pool: &sqlx::PgPool, org: Option<&str>) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        SELECT o.id
        FROM orgs o
        WHERE o.storage_limit IS NOT NULL
            AND ($1::text IS NULL OR o.id = $1)
            AND o.storage_limit < (
                SELECT COALESCE(SUM(n), 0)
                FROM (
                    SELECT c.size AS n
                    FROM caches c
                    WHERE c.org_id = o.id
                    UNION ALL
                    SELECT d.size_delta AS n
                    FROM nix_cache_usage_deltas d
                    JOIN caches c ON c.id = d.cache_id
                    WHERE c.org_id = o.id
                    UNION ALL
                    SELECT e.size
                    FROM go_entries e
                    JOIN caches c ON c.id = e.cache_id
                    WHERE c.org_id = o.id
                        AND e.generation = c.go_generation
                        AND e.uploaded_at IS NOT NULL
                        AND e.expires_at > NOW()
                    UNION ALL
                    SELECT e.size
                    FROM sccache_entries e
                    JOIN caches c ON c.id = e.cache_id
                    WHERE c.org_id = o.id
                        AND e.generation = c.sccache_generation
                        AND e.uploaded_at IS NOT NULL
                        AND e.expires_at > NOW()
                ) usage
            )
        ORDER BY o.id
        "#,
        org,
    )
    .fetch_all(pool)
    .await
}

/// Committed retained bytes: published Nix paths plus live compiler entries.
async fn usage(tx: &mut PgConnection, org: &str) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar!(
        r#"
        SELECT COALESCE(SUM(n), 0)::bigint AS "used!"
        FROM (
            SELECT c.size AS n
            FROM caches c
            WHERE c.org_id = $1
            UNION ALL
            SELECT d.size_delta AS n
            FROM nix_cache_usage_deltas d
            JOIN caches c ON c.id = d.cache_id
            WHERE c.org_id = $1
            UNION ALL
            SELECT e.size
            FROM go_entries e
            JOIN caches c ON c.id = e.cache_id
            WHERE c.org_id = $1
                AND e.generation = c.go_generation
                AND e.uploaded_at IS NOT NULL
                AND e.expires_at > NOW()
            UNION ALL
            SELECT e.size
            FROM sccache_entries e
            JOIN caches c ON c.id = e.cache_id
            WHERE c.org_id = $1
                AND e.generation = c.sccache_generation
                AND e.uploaded_at IS NOT NULL
                AND e.expires_at > NOW()
        ) usage
        "#,
        org,
    )
    .fetch_one(tx)
    .await
}

/// Hold back a new upload for an organization that is over its limit. With
/// nothing left to evict the refusal is final. Otherwise, from 110% of the
/// limit, the caller is asked to retry while the evictor catches up. The read
/// is not exact: concurrent publications may still overshoot.
#[cfg_attr(feature = "profiling", hotpath::measure)]
pub(crate) async fn admit_upload(
    state: &AppState,
    tx: &mut Transaction,
    org: &str,
    limit: i64,
) -> Result<(), ApiError> {
    let used = usage(tx, org).await?;
    if used < limit {
        return Ok(());
    }
    // Only an organization already at its limit pays for this. Driven from the
    // pin and job tables, not one `nix_path_pinned` call per published path.
    let protected = sqlx::query_scalar!(
        r#"
        SELECT COALESCE(SUM(b.file_size), 0)::bigint AS "protected!"
        FROM (
            SELECT
                m.cache_id,
                m.store_path_hash
            FROM pin_paths m
            JOIN pin_revisions r ON r.id = m.revision_id
            JOIN pins p ON p.id = r.pin_id
            JOIN caches c ON c.id = m.cache_id
            WHERE c.org_id = $1
                AND (
                    r.revision = p.current_revision
                    OR p.keep_kind = 'forever'
                    OR (p.keep_kind = 'revisions' AND r.revision > p.current_revision - p.keep_value)
                    OR (p.keep_kind = 'days' AND r.superseded_at > NOW() - p.keep_value * INTERVAL '1 day')
                )
            UNION
            SELECT
                j.cache_id,
                j.store_path_hash
            FROM nix_job_protected_paths($1, NOW()) j
        ) kept
        JOIN published_paths e ON e.cache_id = kept.cache_id
            AND e.store_path_hash = kept.store_path_hash
        JOIN blob_objects b ON b.id = e.blob_object_id
        "#,
        org,
    )
    .fetch_one(&mut **tx)
    .await?;
    if protected >= limit {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Insufficient evictable capacity; delete retained paths first",
        ));
    }
    // used >= limit * 1.1, exactly and without overflow.
    if i128::from(used) * 10 >= i128::from(limit) * 11 {
        state.evictions.request(org);
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Storage is over its limit while older data is evicted; retry",
        )
        .header(header::RETRY_AFTER, HeaderValue::from_static("1")));
    }
    Ok(())
}

/// A candidate as the scan reports it, before its kind is read.
#[derive(sqlx::FromRow)]
struct Candidate {
    kind: String,
    id: String,
    size: i64,
}

struct Victim {
    entry: Entry,
    size: i64,
}

struct Pass {
    removed: usize,
    freed: i64,
    over: bool,
}

/// Bring `org` back to its limit, least recently used first, and return the
/// bytes freed. Each pass is its own transaction and removes at most 256
/// entries; passes repeat while the organization is still over and the last
/// one removed something. Ending over the limit is not an error: whatever
/// remains is pinned, job-protected, being uploaded, or locked by another
/// writer, and the next wake or tick tries again.
///
/// One evictor works on an organization at a time. A pass claims a short-lived
/// CAS lease row in `org_eviction_leases`, and a caller that finds an active
/// lease returns without evicting: two passes that read the same usage would
/// otherwise each remove the whole overage.
#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn evict(state: &AppState, org: &str) -> anyhow::Result<u64> {
    evict_until(state, org, &CancellationToken::new()).await
}

async fn evict_until(
    state: &AppState,
    org: &str,
    stopped: &CancellationToken,
) -> anyhow::Result<u64> {
    // Most wakes find nothing to do. Decide that without a transaction.
    if over_limit(&state.pool, Some(org)).await?.is_empty() {
        return Ok(0);
    }
    let mut freed = 0u64;
    loop {
        let pass = pass(state, org).await?;
        freed = freed.saturating_add(pass.freed.max(0) as u64);
        if pass.removed == 0 || !pass.over || stopped.is_cancelled() {
            return Ok(freed);
        }
    }
}

async fn pass(state: &AppState, org: &str) -> Result<Pass, ApiError> {
    let claim_id = uuid::Uuid::now_v7().to_string();
    let claimed: Option<String> = sqlx::query_scalar(
        "INSERT INTO org_eviction_leases (org_id, claim_id, lease_expires_at) \
         VALUES ($1, $2, NOW() + INTERVAL '60 seconds') \
         ON CONFLICT (org_id) DO UPDATE \
         SET claim_id = EXCLUDED.claim_id, lease_expires_at = EXCLUDED.lease_expires_at \
         WHERE org_eviction_leases.lease_expires_at <= NOW() \
         RETURNING claim_id",
    )
    .bind(org)
    .bind(&claim_id)
    .fetch_optional(&state.pool)
    .await?;
    if claimed.is_none() {
        // Another evictor, here or on another instance, holds the lease.
        return Ok(Pass {
            removed: 0,
            freed: 0,
            over: false,
        });
    }
    let result = pass_inner(state, org).await;
    let _ = sqlx::query("DELETE FROM org_eviction_leases WHERE org_id = $1 AND claim_id = $2")
        .bind(org)
        .bind(&claim_id)
        .execute(&state.pool)
        .await;
    result
}

async fn pass_inner(state: &AppState, org: &str) -> Result<Pass, ApiError> {
    let idle = |over| Pass {
        removed: 0,
        freed: 0,
        over,
    };
    let mut tx = db::begin(state).await?;
    let limit: Option<i64> = sqlx::query_scalar("SELECT storage_limit FROM orgs WHERE id = $1")
        .bind(org)
        .fetch_optional(&mut *tx)
        .await?
        .flatten();
    let Some(limit) = limit else {
        tx.rollback().await?;
        return Ok(idle(false));
    };
    let used = usage(&mut tx, org).await?;
    if used <= limit {
        tx.rollback().await?;
        return Ok(idle(false));
    }
    let candidates = sqlx::query_as::<_, Candidate>(
        r#"
        WITH active AS MATERIALIZED (
            SELECT
                u.cache_id,
                u.store_path_hash
            FROM upload_sessions u
            JOIN caches c ON c.id = u.cache_id
            WHERE c.org_id = $1
                AND (
                    u.status = 'finalizing'
                    OR (u.status IN ('pending', 'uploading', 'streaming') AND u.expires_at > NOW())
                )
        ), pinned AS MATERIALIZED (
            SELECT DISTINCT
                m.cache_id,
                m.store_path_hash
            FROM pin_paths m
            JOIN pin_revisions r ON r.id = m.revision_id
            JOIN pins p ON p.id = r.pin_id
            JOIN caches c ON c.id = m.cache_id
            WHERE c.org_id = $1
                AND (
                    r.revision = p.current_revision
                    OR p.keep_kind = 'forever'
                    OR (p.keep_kind = 'revisions' AND r.revision > p.current_revision - p.keep_value)
                    OR (p.keep_kind = 'days' AND r.superseded_at > NOW() - p.keep_value * INTERVAL '1 day')
                )
        ), job_protected AS MATERIALIZED (
            SELECT
                j.cache_id,
                j.store_path_hash
            FROM nix_job_protected_paths($1, NOW()) j
        ), installing AS MATERIALIZED (
            SELECT
                i.file_hash,
                i.compression
            FROM nar_installations i
        )
        SELECT
            kind,
            id,
            size
        FROM (
            (
                SELECT
                    'nix'::text AS kind,
                    e.id::text AS id,
                    b.file_size AS size,
                    GREATEST(e.last_pushed_at, e.last_accessed_at) AS used
                FROM published_paths e
                JOIN caches c ON c.id = e.cache_id
                JOIN blob_objects b ON b.id = e.blob_object_id
                WHERE c.org_id = $1
                    AND NOT EXISTS (
                        SELECT 1 FROM pinned p
                        WHERE p.cache_id = e.cache_id AND p.store_path_hash = e.store_path_hash
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM job_protected j
                        WHERE j.cache_id = e.cache_id AND j.store_path_hash = e.store_path_hash
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM active a
                        WHERE a.cache_id = e.cache_id AND a.store_path_hash = e.store_path_hash
                    )
                    AND NOT EXISTS (
                        SELECT 1 FROM installing i
                        WHERE i.file_hash = b.file_hash AND i.compression = b.compression
                    )
                ORDER BY GREATEST(e.last_pushed_at, e.last_accessed_at), e.id::text
                LIMIT 256
            )
            UNION ALL
            (
                SELECT
                    'go'::text AS kind,
                    e.id,
                    e.size,
                    GREATEST(e.uploaded_at, e.last_accessed_at) AS used
                FROM go_entries e
                JOIN caches c ON c.id = e.cache_id
                WHERE c.org_id = $1
                    AND e.generation = c.go_generation
                    AND e.uploaded_at IS NOT NULL
                    AND e.expires_at > NOW()
                ORDER BY GREATEST(e.uploaded_at, e.last_accessed_at), e.id
                LIMIT 256
            )
            UNION ALL
            (
                SELECT
                    'sccache'::text AS kind,
                    e.id,
                    e.size,
                    GREATEST(e.uploaded_at, e.last_accessed_at) AS used
                FROM sccache_entries e
                JOIN caches c ON c.id = e.cache_id
                WHERE c.org_id = $1
                    AND e.generation = c.sccache_generation
                    AND e.uploaded_at IS NOT NULL
                    AND e.expires_at > NOW()
                ORDER BY GREATEST(e.uploaded_at, e.last_accessed_at), e.id
                LIMIT 256
            )
        ) victims
        ORDER BY used, kind, id
        LIMIT 256
        "#,
    )
    .bind(org)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .map(|row| Victim {
        entry: Entry::parse(&row.kind, &row.id).expect("the scan selects tracked entries"),
        size: row.size,
    })
    .collect::<Vec<_>>();
    if candidates.is_empty() {
        tx.rollback().await?;
        return Ok(idle(true));
    }
    // Control-plane OCC fence on the org's caches (HOT no-op update on `size`;
    // does not conflict with hot-path uploads/reads) before re-reading usage
    // and deleting victims so concurrent pin creation or job authorization
    // cannot write-skew against eviction.
    sqlx::query(
        "UPDATE caches SET size = size WHERE id IN (SELECT id FROM caches WHERE org_id = $1 ORDER BY id)",
    )
    .bind(org)
    .execute(&mut *tx)
    .await?;
    // Re-read usage after scanning so overage removed concurrently is not
    // double-evicted, then pick LRU victims up to the limit.
    let used = usage(&mut tx, org).await?;
    if used <= limit {
        tx.rollback().await?;
        return Ok(idle(false));
    }
    let mut victims = Vec::new();
    let mut remaining = used;
    for v in candidates {
        if remaining <= limit {
            break;
        }
        remaining = remaining.saturating_sub(v.size);
        victims.push(v);
    }
    if victims.is_empty() {
        tx.rollback().await?;
        return Ok(idle(true));
    }
    sqlx::query!(
        r#"
        SELECT SET_CONFIG('snowstead.eviction_reason', 'capacity', TRUE)
        "#
    )
    .fetch_one(&mut *tx)
    .await?;
    let mut removed = 0usize;
    let mut freed = 0i64;
    let mut deleted_nix_caches: Vec<i32> = Vec::new();
    let mut deleted_nix_hashes: Vec<String> = Vec::new();
    let nix_sizes: HashMap<i64, i64> = victims
        .iter()
        .filter_map(|v| v.entry.nix_id().map(|id| (id, v.size)))
        .collect();
    let ids: Vec<i64> = nix_sizes.keys().copied().collect();
    if !ids.is_empty() {
        // Re-check all protection predicates atomically inside the DELETE so no
        // row locks are needed on published_paths or upload_sessions.
        let deleted: Vec<(i64, i32, String)> = sqlx::query_as(
            "DELETE FROM published_paths e \
             WHERE e.id = ANY($1) \
                 AND EXISTS ( \
                     SELECT 1 FROM orgs o \
                     WHERE o.id = $2 AND o.storage_limit IS NOT NULL AND o.storage_limit <= $3 \
                 ) \
                 AND NOT nix_path_pinned(e.cache_id, e.store_path_hash, NOW()) \
                 AND NOT EXISTS ( \
                     SELECT 1 FROM nix_job_protected_paths($2, NOW()) j \
                     WHERE j.cache_id = e.cache_id AND j.store_path_hash = e.store_path_hash \
                 ) \
                 AND NOT EXISTS ( \
                     SELECT 1 \
                     FROM upload_sessions u \
                     WHERE u.cache_id = e.cache_id \
                         AND u.store_path_hash = e.store_path_hash \
                         AND ( \
                             u.status = 'finalizing' \
                             OR (u.status IN ('pending', 'uploading', 'streaming') AND u.expires_at > NOW()) \
                         ) \
                 ) \
                 AND NOT EXISTS ( \
                     SELECT 1 \
                     FROM blob_objects b \
                     JOIN nar_installations i ON i.file_hash = b.file_hash AND i.compression = b.compression \
                     WHERE b.id = e.blob_object_id \
                 ) \
             RETURNING e.id, e.cache_id, e.store_path_hash",
        )
        .bind(&ids)
        .bind(org)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
        removed += deleted.len();
        for (id, cache_id, hash) in deleted {
            if let Some(&size) = nix_sizes.get(&id) {
                freed = freed.saturating_add(size);
            }
            deleted_nix_caches.push(cache_id);
            deleted_nix_hashes.push(hash);
        }
    }
    for compiler in Compiler::ALL {
        let ids: Vec<_> = victims
            .iter()
            .filter_map(|v| v.entry.compiler_id(compiler).map(str::to_owned))
            .collect();
        if ids.is_empty() {
            continue;
        }
        let sizes: Vec<i64> = match compiler {
            Compiler::Go => {
                sqlx::query_scalar(
                    "UPDATE go_entries e \
                     SET cache_id = NULL \
                     FROM caches c \
                     JOIN orgs o ON o.id = c.org_id \
                     WHERE e.id = ANY($1) \
                         AND c.id = e.cache_id \
                         AND c.org_id = $2 \
                         AND o.storage_limit IS NOT NULL \
                         AND o.storage_limit <= $3 \
                         AND e.generation = c.go_generation \
                         AND e.uploaded_at IS NOT NULL \
                         AND e.expires_at > NOW() \
                     RETURNING e.size",
                )
                .bind(&ids)
                .bind(org)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await?
            }
            Compiler::Sccache => {
                sqlx::query_scalar(
                    "UPDATE sccache_entries e \
                     SET cache_id = NULL \
                     FROM caches c \
                     JOIN orgs o ON o.id = c.org_id \
                     WHERE e.id = ANY($1) \
                         AND c.id = e.cache_id \
                         AND c.org_id = $2 \
                         AND o.storage_limit IS NOT NULL \
                         AND o.storage_limit <= $3 \
                         AND e.generation = c.sccache_generation \
                         AND e.uploaded_at IS NOT NULL \
                         AND e.expires_at > NOW() \
                     RETURNING e.size",
                )
                .bind(&ids)
                .bind(org)
                .bind(limit)
                .fetch_all(&mut *tx)
                .await?
            }
        };
        removed += sizes.len();
        for size in sizes {
            freed = freed.saturating_add(size);
        }
    }
    if removed == 0 {
        tx.rollback().await?;
        return Ok(idle(false));
    }
    // Lock-free OCC validation right before commit in a single round trip:
    // under READ COMMITTED this takes a fresh snapshot, so if a concurrent
    // limit raise, owner deletion, pin creation, or job authorization
    // committed while our DELETE ran, we roll back instead of violating those
    // invariants. Note: we query `push_jobs`/`push_job_members` directly
    // instead of `nix_job_protected_paths()` because the deleted rows are no
    // longer in `published_paths` inside this transaction.
    let (current_limit, current_usage, now_protected): (Option<i64>, i64, bool) = sqlx::query_as(
        "SELECT \
             o.storage_limit, \
             CASE WHEN o.storage_limit IS NULL OR o.storage_limit > $4 OR o.storage_limit = 0 THEN 0::bigint ELSE ( \
                 SELECT COALESCE(SUM(n), 0)::bigint FROM ( \
                     SELECT c.size AS n FROM caches c WHERE c.org_id = $1 \
                     UNION ALL \
                     SELECT d.size_delta AS n FROM nix_cache_usage_deltas d JOIN caches c ON c.id = d.cache_id WHERE c.org_id = $1 \
                     UNION ALL \
                     SELECT e.size FROM go_entries e JOIN caches c ON c.id = e.cache_id \
                     WHERE c.org_id = $1 AND e.generation = c.go_generation AND e.uploaded_at IS NOT NULL AND e.expires_at > NOW() \
                     UNION ALL \
                     SELECT e.size FROM sccache_entries e JOIN caches c ON c.id = e.cache_id \
                     WHERE c.org_id = $1 AND e.generation = c.sccache_generation AND e.uploaded_at IS NOT NULL AND e.expires_at > NOW() \
                 ) usage \
             ) END, \
             EXISTS ( \
                 SELECT 1 \
                 FROM UNNEST($2::int[], $3::text[]) AS d(cache_id, store_path_hash) \
                 WHERE nix_path_pinned(d.cache_id, d.store_path_hash, NOW()) \
                     OR EXISTS ( \
                         SELECT 1 \
                         FROM push_jobs j \
                         JOIN push_job_members m ON m.job_id = j.id \
                         JOIN api_tokens t ON t.jti = j.authorization_jti \
                         WHERE j.cache_id = d.cache_id \
                             AND m.store_path_hash = d.store_path_hash \
                             AND j.state = 'sealed' \
                             AND j.authorization_jti IS NOT NULL \
                             AND j.idle_expires_at > NOW() \
                             AND j.hard_expires_at > NOW() \
                             AND j.authorization_expires_at > NOW() \
                             AND t.revoked_at IS NULL \
                     ) \
             ) \
         FROM orgs o WHERE o.id = $1",
    )
    .bind(org)
    .bind(&deleted_nix_caches)
    .bind(&deleted_nix_hashes)
    .bind(limit)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or((None, 0, false));
    let Some(current_limit) = current_limit else {
        tx.rollback().await?;
        return Ok(idle(false));
    };
    if current_limit > limit
        || (current_limit > 0 && current_usage.saturating_add(freed) <= current_limit)
        || now_protected
    {
        tx.rollback().await?;
        return Ok(idle(false));
    }
    tx.commit().await?;
    state.totals.wake(state);
    Ok(Pass {
        removed,
        freed,
        over: if current_limit == 0 {
            used.saturating_sub(freed) > 0
        } else {
            current_usage > current_limit
        },
    })
}
