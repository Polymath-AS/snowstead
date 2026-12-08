use std::{
    cell::UnsafeCell,
    collections::BTreeSet,
    io,
    sync::atomic::{AtomicBool, Ordering},
};
use tokio::sync::mpsc;

use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use sha2::{Digest, Sha256};

use crate::{
    AppState,
    auth::authorize_read,
    cache::{
        NAME_MAX, SLUG_MAX, cache_path, empty_stream_body, etag_matches, nix32_hash, sha256_hex,
        valid_name,
    },
    error::ApiError,
    protocol_policy::CallerLimit,
    signing,
};

pub(crate) const INFO: &str = "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n";
/// Edge lifetime of public organization-host metadata; purges usually end it sooner.
const EDGE_TTL: &str = "max-age=3600";
/// Marks the one response class the organization-host ingress lets the edge
/// keep; it forces `no-store` on everything else.
#[derive(Clone, Copy)]
pub(crate) struct EdgeCacheable;

/// Lock-free coalescing flusher for Nix `published_paths.last_accessed_at` telemetry.
/// Keeps best-effort LRU stamps to at most one database connection so mass-query
/// `.narinfo` bursts never starve the primary pool.
pub(crate) struct NixAccessMeter {
    tx: mpsc::Sender<(i32, String)>,
    rx: UnsafeCell<Option<mpsc::Receiver<(i32, String)>>>,
    started: AtomicBool,
}

// SAFETY: `rx` is only ever taken once by the single winner of
// `started.compare_exchange(false, true, AcqRel, Acquire)`.
unsafe impl Sync for NixAccessMeter {}

impl Default for NixAccessMeter {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(4096);
        Self {
            tx,
            rx: UnsafeCell::new(Some(rx)),
            started: AtomicBool::new(false),
        }
    }
}

impl NixAccessMeter {
    pub(crate) fn record(&self, state: &AppState, cache: i32, hash: &str) {
        let _ = self.tx.try_send((cache, hash.to_owned()));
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
                    drain_nix_accesses(owned, rx).await;
                });
            }
        }
    }
}

async fn flush_nix_accesses(pool: &sqlx::PgPool, batch: BTreeSet<(i32, String)>) {
    if batch.is_empty() {
        return;
    }
    let mut caches = Vec::with_capacity(batch.len());
    let mut hashes = Vec::with_capacity(batch.len());
    for (cache, hash) in batch {
        caches.push(cache);
        hashes.push(hash);
    }
    if sqlx::query(
        "UPDATE published_paths p \
         SET last_accessed_at = NOW() \
         FROM UNNEST($1::int[], $2::text[]) AS v(cache_id, store_path_hash) \
         WHERE p.cache_id = v.cache_id \
             AND p.store_path_hash = v.store_path_hash \
             AND (p.last_accessed_at IS NULL OR p.last_accessed_at < NOW() - INTERVAL '5 minutes')",
    )
    .bind(&caches)
    .bind(&hashes)
    .execute(pool)
    .await
    .is_err()
    {
        tracing::warn!("Recording Nix access failed");
    }
}

async fn drain_nix_accesses(state: AppState, mut rx: mpsc::Receiver<(i32, String)>) {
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
                    let mut set = BTreeSet::new();
                    set.insert(pair);
                    while let Ok(next) = rx.try_recv() {
                        set.insert(next);
                    }
                    flush_nix_accesses(&state.pool, set).await;
                }
                break;
            }
        };
        let mut set = BTreeSet::new();
        set.insert(first);
        while let Ok(next) = rx.try_recv() {
            set.insert(next);
        }
        flush_nix_accesses(&state.pool, set).await;
    }
}

/// Stamp a publication the narinfo read found due. Readers skip this round
/// trip while the stamp is fresh; batched flushing keeps telemetry off the pool.
fn record_access(state: &AppState, cache: i32, hash: &str) {
    state.nix_accesses.record(state, cache, hash);
}

/// Count an admitted private transfer at its start, for its full size.
/// Concurrent downloads coalesce into one tracked flusher rather than
/// contending on the same `bandwidth_daily` row lock.
fn record_transfer(state: &AppState, org: &str, cache: i32, bytes: u64) {
    state.bandwidth.record(state, org, cache, "nix", bytes);
}

fn missing(private: bool) -> Response {
    (
        StatusCode::NOT_FOUND,
        [(
            "cache-control",
            if private {
                "private, no-cache"
            } else {
                "no-store"
            },
        )],
        "Not Found",
    )
        .into_response()
}

fn storage_error(error: io::Error, private: bool) -> Result<Response, ApiError> {
    if error.kind() == io::ErrorKind::NotFound {
        Ok(missing(private))
    } else {
        Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        ))
    }
}

fn valid_blob(hash: &str, compression: &str) -> bool {
    sha256_hex(hash) && matches!(compression, "zstd" | "xz" | "bzip2" | "none")
}

/// Called only after public cache/product and (for NARs) membership admission.
fn public_delivery(
    state: &AppState,
    request: &axum::http::request::Parts,
    key: &str,
) -> Option<Response> {
    if state.config.public_cache_origin.is_empty() {
        return None;
    }
    // Only committed bucket pointers or validated legacy keys enter the URL.
    // Never forward a token,
    // request query, or caller-controlled authority to the public bucket.
    let location = format!(
        "{}/{key}",
        state.config.public_cache_origin.trim_end_matches('/')
    );
    let target = reqwest::Url::parse(&location).expect("validated public cache origin");
    // URL normalization handles case, IPv6, and explicit default ports.
    let same_origin_authority = |authority: &str| {
        reqwest::Url::parse(&format!("{}://{authority}", target.scheme()))
            .is_ok_and(|url| url.origin() == target.origin())
    };
    let same_authority = request
        .uri
        .authority()
        .is_some_and(|v| same_origin_authority(v.as_str()))
        || request
            .headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(same_origin_authority);
    let configured_origin = reqwest::Url::parse(&state.config.public_url).ok();
    // public_url is trusted configuration. Host/URI checks are conservative
    // (scheme-independent); spoofable Forwarded/X-Forwarded-* are never used.
    let configured_same_origin =
        configured_origin.is_some_and(|url| url.origin() == target.origin());
    if request.uri.path() == target.path() && (same_authority || configured_same_origin) {
        return Some(
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                [("cache-control", "no-store")],
                "Public cache redirect loop",
            )
                .into_response(),
        );
    }
    Some(
        (
            StatusCode::TEMPORARY_REDIRECT,
            [("location", target.as_str()), ("cache-control", "no-store")],
        )
            .into_response(),
    )
}

pub async fn handle(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    #[cfg(feature = "profiling")]
    let _profile = hotpath::functions::build_measurement_guard_block(
        concat!(module_path!(), "::handle"),
        false,
    );
    let client_ip = crate::app::client_ip(&state, &request);
    let (request, _) = request.into_parts();
    let alias = request
        .extensions
        .get::<crate::cache_host::OrganizationHost>();
    if request.method != Method::GET && request.method != Method::HEAD {
        return Ok((
            StatusCode::METHOD_NOT_ALLOWED,
            [("allow", "GET, HEAD")],
            "Method Not Allowed",
        )
            .into_response());
    }
    let mut segments: Vec<_> = request
        .uri
        .path()
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    if alias.is_none() && segments.first() == Some(&"private") {
        segments.remove(0);
    }
    if alias.is_none()
        && let ["nar", hash, file] = segments.as_slice()
        && let Some(compression) = file.strip_suffix(".nar")
    {
        if !valid_blob(hash, compression) {
            return Ok(missing(false));
        }
        // A public object left behind by a withdrawal never becomes an
        // unscoped way to read a private cache's content.
        let mut key = unscoped_public_nar_on(state.read_pool(), hash, compression).await?;
        if key.is_none() && state.has_read_replica() {
            key = unscoped_public_nar_on(&state.pool, hash, compression).await?;
        }
        let Some(key) = key else {
            return Ok(missing(false));
        };
        if let Some(response) = public_delivery(&state, &request, &key) {
            return Ok(response);
        }
        return nar(&state, &request, &key, None).await;
    }
    if segments.len() < 2 {
        return Ok(missing(false));
    }
    let (slug, name, rest) = if let Some(host) = alias {
        // Alias paths are strict, cache-scoped paths, not canonical paths or
        // the legacy /private prefix. Do not normalize repeated separators.
        if request.uri.path().split('/').skip(1).any(str::is_empty) {
            return Ok(missing(false));
        }
        (host.0.as_str(), segments[0], &segments[1..])
    } else if segments[1] == "nix-cache-info"
        || segments[1] == "nar"
        || segments[1].ends_with(".narinfo")
    {
        ("default", segments[0], &segments[1..])
    } else {
        if segments.len() < 3 {
            return Ok(missing(false));
        }
        (segments[0], segments[1], &segments[2..])
    };
    if !valid_name(name, NAME_MAX)
        || !valid_name(slug, SLUG_MAX)
        || matches!(slug, "nar" | "private" | "_api" | "healthz")
    {
        return Ok(missing(false));
    }
    enum NixPath<'a> {
        CacheInfo,
        Narinfo(&'a str),
        Nar { hash: &'a str, compression: &'a str },
        Unknown,
    }
    let nix_path = match rest {
        ["nix-cache-info"] => NixPath::CacheInfo,
        [file] => file
            .strip_suffix(".narinfo")
            .filter(|hash| nix32_hash(hash))
            .map_or(NixPath::Unknown, NixPath::Narinfo),
        ["nar", hash, file] => file
            .strip_suffix(".nar")
            .filter(|compression| valid_blob(hash, compression))
            .map_or(NixPath::Unknown, |compression| NixPath::Nar {
                hash,
                compression,
            }),
        _ => NixPath::Unknown,
    };
    // One statement admits the cache and reads what the request names, so a
    // public read is a single round trip whether or not the path exists.
    let (cache, key) = match nix_path {
        NixPath::Nar { hash, compression } => {
            scoped_nar(&state, name, slug, hash, compression).await?
        }
        NixPath::Narinfo(hash) => (scoped_cache(&state, name, slug, Some(hash)).await?, None),
        NixPath::CacheInfo | NixPath::Unknown => {
            (scoped_cache(&state, name, slug, None).await?, None)
        }
    };
    let Some(cache) = cache else {
        return Ok(missing(false));
    };
    let (id, org) = (cache.id, cache.org_id.as_str());
    let private = !cache.is_public;
    let path = cache_path(slug, name);
    // Nothing read about the path is used, or changes the response, until a
    // private cache's caller is authorized.
    if private {
        authorize_read(&request.headers, &state, id, name, org).await?;
        let ip = client_ip.as_deref().unwrap_or("unknown");
        state
            .protocol_limits
            .check(CallerLimit::Read, &format!("{path}:{ip}"))?;
    }
    // Historical private addresses stay authenticated but do not expose
    // leftovers after an organization moves to a new slug.
    if cache.slug != slug {
        return Ok(missing(private));
    }
    // A public cache's metadata on its organization host may stay at the edge
    // for an hour: migration 0022's triggers purge every response whose
    // publication, visibility, name, or signing changes. Browsers and Nix
    // still see the origin Cache-Control.
    let edge = !private && alias.is_some() && crate::cdn::edge_reads(&state);
    let edge_cache = |mut response: Response| {
        if edge && matches!(response.status(), StatusCode::OK | StatusCode::NOT_FOUND) {
            response.extensions_mut().insert(EdgeCacheable);
            response.headers_mut().insert(
                "cloudflare-cdn-cache-control",
                header::HeaderValue::from_static(EDGE_TTL),
            );
        }
        response
    };
    match nix_path {
        NixPath::CacheInfo => Ok(edge_cache(
            (
                [
                    ("content-type", "text/x-nix-cache-info"),
                    (
                        "cache-control",
                        if private {
                            "private, no-cache"
                        } else {
                            "public, max-age=3600"
                        },
                    ),
                    ("content-length", &INFO.len().to_string()),
                ],
                INFO,
            )
                .into_response(),
        )),
        NixPath::Narinfo(hash) => {
            let stamp_due = cache.stamp_due;
            // Public NARs are served by the CDN; the org host only redirects there.
            let to_cdn = edge && !state.config.public_cache_origin.is_empty();
            let response = scoped_narinfo(&state, &request, cache, to_cdn, hash)?;
            if stamp_due && response.status().is_success() {
                record_access(&state, id, hash);
            }
            Ok(edge_cache(response))
        }
        NixPath::Nar { .. } => {
            let Some(key) = key else {
                return Ok(missing(private));
            };
            if !private && let Some(response) = public_delivery(&state, &request, &key) {
                return Ok(response);
            }
            nar(
                &state,
                &request,
                &key,
                if private { Some((id, org)) } else { None },
            )
            .await
        }
        NixPath::Unknown => Ok(missing(private)),
    }
}

async fn unscoped_public_nar_on(
    pool: &sqlx::PgPool,
    hash: &str,
    compression: &str,
) -> Result<Option<String>, ApiError> {
    let key = sqlx::query_scalar::<_, Option<String>>(
        r#"
            SELECT COALESCE(b.public_key, CASE WHEN b.r2_key NOT LIKE '%/objects/%'
                THEN 'nar/' || b.file_hash || '/' || b.compression || '.nar' END)
            FROM published_paths p
            JOIN blob_objects b ON b.id = p.blob_object_id
            JOIN caches c ON c.id = p.cache_id
            WHERE c.is_public
                AND b.file_hash = $1
                AND b.compression = $2
                AND EXISTS (
                    SELECT 1
                    FROM cache_protocols cp
                    WHERE cp.cache_id = c.id
                        AND cp.protocol = 'nix'
                )
            LIMIT 1
        "#,
    )
    .bind(hash)
    .bind(compression)
    .fetch_optional(pool)
    .await?
    .flatten();
    Ok(key)
}

/// Admit a scoped Nix cache, reading the narinfo publication when one is named.
async fn scoped_cache(
    state: &AppState,
    name: &str,
    slug: &str,
    narinfo: Option<&str>,
) -> Result<Option<ScopedCache>, ApiError> {
    let cache = scoped_cache_on(state.read_pool(), name, slug, narinfo).await?;
    let miss = match &cache {
        None => true,
        Some(c) => narinfo.is_some() && c.store_path.is_none(),
    };
    if miss && state.has_read_replica() {
        return scoped_cache_on(&state.pool, name, slug, narinfo).await;
    }
    Ok(cache)
}

async fn scoped_cache_on(
    pool: &sqlx::PgPool,
    name: &str,
    slug: &str,
    narinfo: Option<&str>,
) -> Result<Option<ScopedCache>, ApiError> {
    // SQL publication is authoritative. Never consult mutable metadata objects:
    // new publications no longer write them, and old ones may be stale.
    // Read signing columns in the same fresh statement snapshot as publication.
    let cache = sqlx::query_as!(
        ScopedCache,
        r#"
        SELECT
            c.id,
            c.org_id,
            c.is_public,
            o.slug,
            c.signing_key_name,
            c.signing_public_key,
            c.signing_key_sealed,
            p.store_path AS "store_path?",
            p.nar_hash AS "nar_hash?",
            p.nar_size AS "nar_size?",
            p.references_json AS "references_json?",
            p.deriver,
            p.system,
            p.signatures_json AS "signatures_json?",
            b.file_hash AS "file_hash?",
            b.file_size AS "file_size?",
            b.compression AS "compression?",
            CASE WHEN c.is_public THEN COALESCE(b.public_key, CASE WHEN b.r2_key NOT LIKE '%/objects/%'
                THEN 'nar/' || b.file_hash || '/' || b.compression || '.nar' END) END AS "public_key?",
            (
                p.last_accessed_at IS NULL
                OR p.last_accessed_at < NOW() - INTERVAL '5 minutes'
            ) AS "stamp_due!"
        FROM caches c
        JOIN orgs o ON o.id = c.org_id
        LEFT JOIN published_paths p ON p.cache_id = c.id
            AND p.store_path_hash = $3
        LEFT JOIN blob_objects b ON b.id = p.blob_object_id
        WHERE c.name = $1
            AND (o.slug = $2 OR o.moving_from = $2)
            AND EXISTS (
                SELECT 1
                FROM cache_protocols cp
                WHERE cp.cache_id = c.id
                    AND cp.protocol = 'nix'
            )
        "#,
        name,
        slug,
        narinfo,
    )
    .fetch_optional(pool)
    .await?;
    Ok(cache)
}

/// Admit a scoped Nix cache and resolve a published NAR's key in its bucket.
async fn scoped_nar(
    state: &AppState,
    name: &str,
    slug: &str,
    hash: &str,
    compression: &str,
) -> Result<(Option<ScopedCache>, Option<String>), ApiError> {
    let (cache, key) = scoped_nar_on(state.read_pool(), name, slug, hash, compression).await?;
    if (cache.is_none() || key.is_none()) && state.has_read_replica() {
        return scoped_nar_on(&state.pool, name, slug, hash, compression).await;
    }
    Ok((cache, key))
}

async fn scoped_nar_on(
    pool: &sqlx::PgPool,
    name: &str,
    slug: &str,
    hash: &str,
    compression: &str,
) -> Result<(Option<ScopedCache>, Option<String>), ApiError> {
    let (cache, key) = sqlx::query!(
        r#"
            SELECT
                c.id,
                c.org_id,
                c.is_public,
                o.slug,
                (
                    SELECT CASE WHEN NOT c.is_public THEN
                        COALESCE(b.private_key, CASE WHEN b.r2_key NOT LIKE '%/objects/%'
                            THEN 'nars/sha256/' || b.file_hash || '/' || b.compression || '.nar' END)
                    ELSE
                        COALESCE(b.public_key, CASE WHEN b.r2_key NOT LIKE '%/objects/%'
                            THEN 'nar/' || b.file_hash || '/' || b.compression || '.nar' END)
                    END
                    FROM published_paths p
                    JOIN blob_objects b ON b.id = p.blob_object_id
                    WHERE p.cache_id = c.id
                        AND b.file_hash = $3
                        AND b.compression = $4
                    LIMIT 1
                ) AS key
            FROM caches c
            JOIN orgs o ON o.id = c.org_id
            WHERE c.name = $1
                AND (o.slug = $2 OR o.moving_from = $2)
                AND EXISTS (
                    SELECT 1
                    FROM cache_protocols cp
                    WHERE cp.cache_id = c.id
                        AND cp.protocol = 'nix'
                )
        "#,
        name,
        slug,
        hash,
        compression,
    )
    .fetch_optional(pool)
    .await?
    .map(|row| {
        let cache = ScopedCache {
            id: row.id,
            org_id: row.org_id,
            is_public: row.is_public,
            slug: row.slug,
            ..Default::default()
        };
        (cache, row.key)
    })
    .unzip();
    Ok((cache, key.flatten()))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn nar(
    state: &AppState,
    request: &axum::http::request::Parts,
    key: &str,
    scope: Option<(i32, &str)>,
) -> Result<Response, ApiError> {
    let private = scope.is_some();
    let object = match if request.method == Method::HEAD {
        state
            .storage
            .head(private, key)
            .await
            .map(|metadata| (metadata, None))
    } else {
        state
            .storage
            .open_stream(private, key)
            .await
            .map(|object| (object.metadata, Some(object.stream)))
    } {
        Ok(object) => object,
        Err(error) => return storage_error(error, private),
    };
    let (metadata, stream) = object;
    let size = metadata.size;
    if let Some((id, org)) = scope
        && request.method == Method::GET
    {
        // Like the hosted read path; HEADs do not count.
        record_transfer(state, org, id, size);
    }
    let body = stream.map_or_else(Body::empty, |stream| {
        Body::from_stream(crate::profile_stream!(stream, label = "reads.nar_body"))
    });
    Ok((
        [
            ("content-type", "application/x-nix-nar"),
            (
                "cache-control",
                if private {
                    "private, no-cache"
                } else {
                    "public, max-age=31536000, immutable"
                },
            ),
            ("content-length", &size.to_string()),
        ],
        body,
    )
        .into_response())
}

/// A Nix cache as a scoped read addresses it. The publication columns are
/// present only when the requested narinfo is published in that cache; a NAR
/// request reads none of them.
#[derive(Default)]
struct ScopedCache {
    id: i32,
    org_id: String,
    is_public: bool,
    slug: String,
    signing_key_name: Option<String>,
    signing_public_key: Option<String>,
    signing_key_sealed: Option<String>,
    store_path: Option<String>,
    nar_hash: Option<String>,
    nar_size: Option<i64>,
    references_json: Option<String>,
    deriver: Option<String>,
    system: Option<String>,
    signatures_json: Option<String>,
    file_hash: Option<String>,
    file_size: Option<i64>,
    compression: Option<String>,
    /// The public bucket key of the published NAR, for public caches only.
    public_key: Option<String>,
    /// The publication's access stamp is missing or older than five minutes.
    stamp_due: bool,
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
fn scoped_narinfo(
    state: &AppState,
    request: &axum::http::request::Parts,
    p: ScopedCache,
    to_cdn: bool,
    hash: &str,
) -> Result<Response, ApiError> {
    let private = !p.is_public;
    let (
        Some(store_path),
        Some(nar_hash),
        Some(nar_size),
        Some(references_json),
        Some(signatures_json),
        Some(file_hash),
        Some(file_size),
        Some(compression),
    ) = (
        p.store_path,
        p.nar_hash,
        p.nar_size,
        p.references_json,
        p.signatures_json,
        p.file_hash,
        p.file_size,
        p.compression,
    )
    else {
        return Ok(missing(private));
    };
    if !valid_blob(&file_hash, &compression) {
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid stored blob",
        ));
    }
    let nar = signing::Narinfo {
        store_path,
        store_path_hash: hash.to_owned(),
        nar_hash,
        nar_size,
        references: serde_json::from_str(&references_json).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid stored references",
            )
        })?,
        deriver: p.deriver,
        system: p.system,
        signatures: serde_json::from_str(&signatures_json).map_err(|_| {
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Invalid stored signatures",
            )
        })?,
        file_hash,
        file_size,
        compression,
    };
    let key = signing::select_key(
        &state.config,
        p.id,
        p.signing_key_name.as_deref(),
        p.signing_public_key.as_deref(),
        p.signing_key_sealed.as_deref(),
    )?;
    // Point Nix straight at the immutable public object: one request per NAR
    // instead of an origin redirect followed by the CDN fetch.
    let url = match p.public_key.filter(|_| to_cdn) {
        Some(object) => format!(
            "{}/{object}",
            state.config.public_cache_origin.trim_end_matches('/')
        ),
        None => format!("nar/{}/{}.nar", nar.file_hash, nar.compression),
    };
    let body = signing::render_at(
        &url,
        &nar,
        key.as_ref()
            .map(|(name, key)| (name.as_str(), key.as_ref())),
    )?;
    let etag = format!("\"{}\"", hex::encode(Sha256::digest(body.as_bytes())));
    // Key activation can change these bytes without changing publication time.
    // There is no truthful Last-Modified, so date preconditions are ignored.
    let status = precondition(&request.headers, &etag);
    let size = body.len();
    let body = if status == StatusCode::OK && request.method == Method::GET {
        Body::from(body)
    } else {
        // Do not let Axum infer a misleading Content-Length: 0 on a 304.
        empty_stream_body()
    };
    let mut response = (
        status,
        [
            ("content-type", "text/x-nix-narinfo"),
            (
                "cache-control",
                if private {
                    "private, no-cache"
                } else {
                    "public, max-age=300"
                },
            ),
            ("etag", &etag),
        ],
        body,
    )
        .into_response();
    if status == StatusCode::OK {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, size.into());
    }
    Ok(response)
}

fn precondition(headers: &HeaderMap, etag: &str) -> StatusCode {
    let value = |key| headers.get(key).and_then(|v| v.to_str().ok());
    if value(header::IF_MATCH).is_some_and(|tag| !etag_matches(tag, etag, false)) {
        StatusCode::PRECONDITION_FAILED
    } else if value(header::IF_NONE_MATCH).is_some_and(|tag| etag_matches(tag, etag, true)) {
        StatusCode::NOT_MODIFIED
    } else {
        StatusCode::OK
    }
}
