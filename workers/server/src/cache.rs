//! Behaviour every cache protocol shares. Nix, Go, sccache, and Bazel keep
//! only their wire grammar; names, callers, preconditions, and request limits
//! are decided here.
use std::cell::UnsafeCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use tokio::sync::mpsc;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
};
use serde_json::Value;
use snowstead_cache_types::{Access, Protocol};

use crate::{
    AppState, auth,
    authz::{self, Action, Principal, Resource},
    error::ApiError,
    protocol_policy::CallerLimit,
};

pub(crate) const SLUG_MAX: usize = 39;
pub(crate) const NAME_MAX: usize = 64;
pub(crate) const NIX32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
pub(crate) const STREAM_CHUNK_BYTES: usize = 256 * 1024;

/// Organization slugs, cache names, and host labels: lowercase letters,
/// digits, and inner dashes.
pub(crate) fn valid_name(name: &str, max: usize) -> bool {
    !name.is_empty()
        && name.len() <= max
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Protocols accept only literal paths: `Path` decodes captures, so a
/// percent-encoded name or digest must not reach the lookup.
pub(crate) fn literal(pathname: &str, slug: &str, name: &str) -> bool {
    !pathname.contains('%') && valid_name(slug, SLUG_MAX) && valid_name(name, NAME_MAX)
}

/// External organization IDs (WorkOS IDs or slugs): 1-128 ASCII alphanumeric,
/// underscore, or hyphen characters.
pub(crate) fn valid_org(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

/// Canonical cache path for Nix metadata and CDN keys.
pub(crate) fn cache_path(slug: &str, name: &str) -> String {
    if slug == "default" {
        name.to_owned()
    } else {
        format!("{slug}/{name}")
    }
}

pub(crate) fn lower_hex(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

/// A lowercase SHA-256 digest, as every protocol addresses content.
pub(crate) fn sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(lower_hex)
}

/// A 32-character Nix base32 store path hash.
pub(crate) fn nix32_hash(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| NIX32.contains(&b))
}

/// Exact integer representable in IEEE-754 double / JavaScript `Number`.
pub(crate) fn safe_js_int(value: &Value) -> Option<i64> {
    value
        .as_f64()
        .filter(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
        .map(|n| n as i64)
}

/// RFC 9110 ETag list match (`*`, exact tag, or weak `W/` when `weak` is true).
pub(crate) fn etag_matches(header_value: &str, etag: &str, weak: bool) -> bool {
    header_value.split(',').any(|tag| {
        let tag = tag.trim();
        tag == "*"
            || if weak {
                tag.strip_prefix("W/").unwrap_or(tag) == etag
            } else {
                tag == etag
            }
    })
}

/// Empty streaming body so Axum does not synthesize `Content-Length: 0` on
/// responses such as `304 Not Modified` or `HEAD`.
pub(crate) fn empty_stream_body() -> Body {
    Body::from_stream(futures_util::stream::empty::<
        Result<axum::body::Bytes, std::io::Error>,
    >())
}

pub(crate) fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "Not Found")
}

pub(crate) fn method_not_allowed(allow: &'static str) -> ApiError {
    ApiError::new(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
        .header(header::ALLOW, HeaderValue::from_static(allow))
}

/// A declared body size: required, plain decimal, and at most `max`.
pub(crate) fn content_length(headers: &HeaderMap, max: u64) -> Result<u64, ApiError> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| ApiError::new(StatusCode::LENGTH_REQUIRED, "Content-Length required"))?
        .parse::<u64>()
        .ok()
        .filter(|size| *size <= max)
        .ok_or_else(|| ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "Artifact is too large"))
}

/// Authenticate a token caller and charge its per-minute budget. This runs
/// before authorization and parsing, so refused requests are also bounded.
pub(crate) async fn caller(
    state: &AppState,
    headers: &HeaderMap,
    limit: CallerLimit,
) -> Result<Principal, ApiError> {
    let principal = auth::authenticate(headers, state).await?;
    state.protocol_limits.check(limit, &principal.actor())?;
    Ok(principal)
}

/// Shared protocol authorization for Go, sccache, and Bazel: public reads pass
/// anonymously; writes and private reads authenticate, rate-limit, and check
/// the cache-scoped protocol permission.
pub(crate) async fn authorize_protocol(
    state: &AppState,
    headers: &HeaderMap,
    protocol: Protocol,
    cache: &Resource<'_>,
    is_public: bool,
    write: bool,
) -> Result<(), ApiError> {
    if !write && is_public {
        return Ok(());
    }
    let limit = if write {
        CallerLimit::Push
    } else {
        CallerLimit::Read
    };
    let principal = caller(state, headers, limit).await?;
    authz::authorize(
        &principal,
        Action::Use(protocol.permission(Access::of(write))),
        cache,
    )?;
    Ok(())
}

/// Lock-free coalescing bandwidth meter backed by a bounded `tokio::sync::mpsc`
/// channel and a single background flusher task per `AppState`, avoiding both
/// in-process mutex contention and `bandwidth_daily` row-lock convoys.
pub(crate) struct BandwidthMeter {
    tx: mpsc::Sender<BandwidthEvent>,
    rx: UnsafeCell<Option<mpsc::Receiver<BandwidthEvent>>>,
    started: AtomicBool,
}

type BandwidthEvent = (String, i32, &'static str, i64);

// SAFETY: `rx` is only ever accessed once by the single winner of
// `started.compare_exchange(false, true, AcqRel, Acquire)`, and moved into the
// single background flusher task.
unsafe impl Sync for BandwidthMeter {}

impl Default for BandwidthMeter {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(8192);
        Self {
            tx,
            rx: UnsafeCell::new(Some(rx)),
            started: AtomicBool::new(false),
        }
    }
}

impl BandwidthMeter {
    /// Accumulate `bytes` for `(org, cache_id, product)` without locking and
    /// ensure the single tracked background flusher is running.
    pub(crate) fn record(
        &self,
        state: &AppState,
        org: &str,
        cache_id: i32,
        product: &'static str,
        bytes: u64,
    ) {
        let Ok(delta) = i64::try_from(bytes) else {
            return;
        };
        if delta <= 0 {
            return;
        }
        let _ = self.tx.try_send((org.to_owned(), cache_id, product, delta));
        if self
            .started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // SAFETY: We won the one-time `started` transition, so no other
            // thread can access `self.rx`.
            let rx = unsafe { (*self.rx.get()).take() };
            if let Some(rx) = rx {
                let owned = state.clone();
                state.tasks.spawn(async move {
                    drain_bandwidth(owned, rx).await;
                });
            }
        }
    }
}

fn coalesce_bandwidth(
    first: BandwidthEvent,
    rx: &mut mpsc::Receiver<BandwidthEvent>,
) -> Vec<BandwidthEvent> {
    let mut pending: BTreeMap<(String, i32, &'static str), i64> = BTreeMap::new();
    let mut insert = |(org, cache_id, product, delta): BandwidthEvent| {
        let entry = pending.entry((org, cache_id, product)).or_insert(0);
        *entry = entry.saturating_add(delta);
    };
    insert(first);
    while let Ok(ev) = rx.try_recv() {
        insert(ev);
    }
    pending
        .into_iter()
        .map(|((org, cache_id, product), bytes)| (org, cache_id, product, bytes))
        .collect()
}

async fn flush_bandwidth_batch(pool: &sqlx::PgPool, batch: Vec<BandwidthEvent>) {
    if batch.is_empty() {
        return;
    }
    let mut orgs = Vec::with_capacity(batch.len());
    let mut caches = Vec::with_capacity(batch.len());
    let mut products = Vec::with_capacity(batch.len());
    let mut bytes = Vec::with_capacity(batch.len());
    for (org, cache_id, product, count) in batch {
        orgs.push(org);
        caches.push(cache_id);
        products.push(product);
        bytes.push(count);
    }
    // Rows are sorted by (org_id, cache_id, product) from BTreeMap, so concurrent
    // flushes across replicas update rows in identical order.
    if sqlx::query(
        "INSERT INTO bandwidth_daily (org_id, cache_id, product, day, bytes) \
         SELECT org_id, cache_id, product, (NOW() AT TIME ZONE 'UTC')::date, bytes \
         FROM UNNEST($1::text[], $2::int4[], $3::text[], $4::bigint[]) \
             AS t(org_id, cache_id, product, bytes) \
         ON CONFLICT (org_id, cache_id, product, day) \
         DO UPDATE SET bytes = bandwidth_daily.bytes + EXCLUDED.bytes",
    )
    .bind(&orgs)
    .bind(&caches)
    .bind(&products)
    .bind(&bytes)
    .execute(pool)
    .await
    .is_err()
    {
        tracing::warn!("Recording cache bandwidth failed");
    }
}

async fn drain_bandwidth(state: AppState, mut rx: mpsc::Receiver<BandwidthEvent>) {
    let stop = state.shutdown_token();
    loop {
        let first = tokio::select! {
            biased;
            item = rx.recv() => match item {
                Some(ev) => ev,
                None => break,
            },
            _ = stop.cancelled() => {
                if let Ok(ev) = rx.try_recv() {
                    let batch = coalesce_bandwidth(ev, &mut rx);
                    flush_bandwidth_batch(&state.pool, batch).await;
                }
                break;
            }
        };
        let batch = coalesce_bandwidth(first, &mut rx);
        flush_bandwidth_batch(&state.pool, batch).await;
    }
}

const COMPACTOR_IDLE: u8 = 0;
const COMPACTOR_RUNNING: u8 = 1;
const COMPACTOR_AGAIN: u8 = 2;

/// Lock-free single-flight background compactor that folds `nix_cache_usage_deltas`
/// into `caches(path_count, size)` after publication commits.
#[derive(Default)]
pub(crate) struct TotalsCompactor {
    state: AtomicU8,
}

impl TotalsCompactor {
    /// Request a background compaction pass. Coalesces concurrent wakes into at
    /// most one running task plus one trailing pass using atomic CAS.
    pub(crate) fn wake(&self, state: &AppState) {
        if !self.request_run() {
            return;
        }
        let owned = state.clone();
        state.tasks.spawn(async move {
            owned.totals.drain_loop(&owned).await;
        });
    }

    fn request_run(&self) -> bool {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            match current {
                COMPACTOR_IDLE => {
                    match self.state.compare_exchange_weak(
                        COMPACTOR_IDLE,
                        COMPACTOR_RUNNING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(next) => current = next,
                    }
                }
                COMPACTOR_RUNNING => {
                    match self.state.compare_exchange_weak(
                        COMPACTOR_RUNNING,
                        COMPACTOR_AGAIN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return false,
                        Err(next) => current = next,
                    }
                }
                _ => return false,
            }
        }
    }

    fn finish_turn(&self) -> bool {
        let mut current = self.state.load(Ordering::Acquire);
        loop {
            match current {
                COMPACTOR_AGAIN => {
                    match self.state.compare_exchange_weak(
                        COMPACTOR_AGAIN,
                        COMPACTOR_RUNNING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return true,
                        Err(next) => current = next,
                    }
                }
                COMPACTOR_RUNNING => {
                    match self.state.compare_exchange_weak(
                        COMPACTOR_RUNNING,
                        COMPACTOR_IDLE,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ) {
                        Ok(_) => return false,
                        Err(next) => current = next,
                    }
                }
                _ => return false,
            }
        }
    }

    async fn drain_loop(&self, state: &AppState) {
        loop {
            if let Err(error) = crate::maintenance::compact_cache_totals(&state.pool).await {
                tracing::debug!(%error, "Deferred Nix cache totals compaction");
            }
            if !self.finish_turn() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn length(value: Option<&str>) -> Result<u64, StatusCode> {
        let mut headers = HeaderMap::new();
        if let Some(value) = value {
            headers.insert(header::CONTENT_LENGTH, value.parse().unwrap());
        }
        content_length(&headers, 8).map_err(|error| error.status)
    }

    #[test]
    fn names_digests_and_lengths() {
        for name in ["a", "a-1", "0a"] {
            assert!(valid_name(name, 3), "{name}");
        }
        for name in ["", "-a", "a-", "A", "a_b", "abcd"] {
            assert!(!valid_name(name, 3), "{name}");
        }
        assert!(literal(
            "/_api/v1/go/acme/main/v1/actions/x",
            "acme",
            "main"
        ));
        assert!(!literal(
            "/_api/v1/go/acme/%6dain/v1/actions/x",
            "acme",
            "main"
        ));
        assert!(valid_org("org_123-abc"));
        assert!(!valid_org(""));
        assert!(!valid_org("org/123"));
        assert_eq!(cache_path("default", "main"), "main");
        assert_eq!(cache_path("acme", "main"), "acme/main");
        assert!(sha256_hex(&"0f".repeat(32)));
        assert!(!sha256_hex(&"0F".repeat(32)));
        assert!(!sha256_hex(&"0".repeat(63)));
        assert!(nix32_hash(&"a".repeat(32)));
        assert!(!nix32_hash(&"e".repeat(32)));
        assert!(etag_matches("W/\"abc\"", "\"abc\"", true));
        assert!(!etag_matches("W/\"abc\"", "\"abc\"", false));
        assert!(etag_matches("\"other\", \"abc\"", "\"abc\"", false));
        assert!(etag_matches("*", "\"abc\"", false));
        assert_eq!(length(Some("8")), Ok(8));
        for missing in [None, Some(""), Some("+1"), Some("1.0")] {
            assert_eq!(length(missing), Err(StatusCode::LENGTH_REQUIRED));
        }
        for large in ["9", "18446744073709551616"] {
            assert_eq!(length(Some(large)), Err(StatusCode::PAYLOAD_TOO_LARGE));
        }
    }

    #[test]
    fn bandwidth_meter_coalesces_in_sorted_order() {
        let (tx, mut rx) = mpsc::channel(16);
        tx.try_send(("org_b".to_owned(), 2, "nix", 100)).unwrap();
        tx.try_send(("org_a".to_owned(), 1, "nix", 40)).unwrap();
        tx.try_send(("org_b".to_owned(), 2, "nix", 25)).unwrap();

        let first = rx.try_recv().unwrap();
        let batch = coalesce_bandwidth(first, &mut rx);
        assert_eq!(
            batch,
            vec![
                ("org_a".to_owned(), 1, "nix", 40),
                ("org_b".to_owned(), 2, "nix", 125),
            ]
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn totals_compactor_coalesces_concurrent_wakes() {
        let compactor = TotalsCompactor::default();
        assert!(compactor.request_run());
        assert!(!compactor.request_run());
        assert!(!compactor.request_run());
        // First turn completes: `again` was set, so one trailing pass runs.
        assert!(compactor.finish_turn());
        // Trailing turn completes with no new wakes: transitions back to Idle.
        assert!(!compactor.finish_turn());
        // Subsequent wake starts a fresh task.
        assert!(compactor.request_run());
    }
}
