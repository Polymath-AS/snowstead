//! Process-local caller limits and lock-free compiler admission.
//! Uses fixed-size atomic slot tables with zero Mutexes or Semaphores on the hot path.
use std::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::Instant,
};

use axum::http::{HeaderValue, StatusCode, header};

use crate::error::ApiError;

/// Power-of-two fixed-size slot table per rate-limit table.
/// 65,536 slots × 8 bytes = 512 KiB, zero heap growth, zero `retain()` pauses.
const SLOT_COUNT: usize = 65_536;
const SLOT_MASK: usize = SLOT_COUNT - 1;

#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub(crate) enum CallerLimit {
    Push,
    Read,
    Management,
}

impl CallerLimit {
    fn requests(self) -> u32 {
        match self {
            Self::Push => 6000,
            Self::Read => 12000,
            Self::Management => 600,
        }
    }

    fn tag(self) -> u64 {
        match self {
            Self::Push => 0x9e37_79b9_7f4a_7c15,
            Self::Read => 0xbf58_476d_1ce4_e5b9,
            Self::Management => 0x94d0_49bb_1331_11eb,
        }
    }
}

pub(crate) struct ProtocolLimits {
    start: Instant,
    /// Packed `(until_sec: u32) << 32 | (count: u32)` per hashed caller slot.
    slots: Box<[AtomicU64]>,
    /// Lock-free counter of currently active sccache requests (observability only, no cap/queue).
    sccache_active: AtomicUsize,
}

impl Default for ProtocolLimits {
    fn default() -> Self {
        let slots = (0..SLOT_COUNT)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            start: Instant::now(),
            slots,
            sccache_active: AtomicUsize::new(0),
        }
    }
}

/// Lock-free RAII guard for an admitted sccache request.
pub(crate) struct Admission {
    active: *const AtomicUsize,
    // Keep the `Arc<ProtocolLimits>` alive while the guard exists.
    _keepalive: std::sync::Arc<ProtocolLimits>,
}

// SAFETY: `active` points into `_keepalive` (`Arc<ProtocolLimits>`), which is `Send + Sync`
// and lives at least as long as `Admission`.
unsafe impl Send for Admission {}
unsafe impl Sync for Admission {}

impl Drop for Admission {
    fn drop(&mut self) {
        // SAFETY: `_keepalive` is dropped after `drop(&mut self)`, so `active` is valid.
        unsafe { &*self.active }.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Fast 64-bit FNV-1a + SplitMix64 finalizer (avoids SHA-256 on every request).
fn slot_index(kind: CallerLimit, caller: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ kind.tag();
    for &b in caller.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    (h as usize) & SLOT_MASK
}

fn limited() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many requests: slow down, and retry in 60 seconds",
    )
    .header(header::RETRY_AFTER, HeaderValue::from_static("60"))
}

#[cfg_attr(feature = "profiling", hotpath::measure_all)]
impl ProtocolLimits {
    pub(crate) fn check(&self, kind: CallerLimit, caller: &str) -> Result<(), ApiError> {
        self.check_at(kind, slot_index(kind, caller), Instant::now())
    }

    fn check_at(&self, kind: CallerLimit, index: usize, now: Instant) -> Result<(), ApiError> {
        let now_sec = now.saturating_duration_since(self.start).as_secs() as u32;
        let limit = kind.requests();
        let slot = &self.slots[index];
        let mut current = slot.load(Ordering::Relaxed);
        loop {
            let until_sec = (current >> 32) as u32;
            let count = current as u32;
            let next = if until_sec <= now_sec {
                let new_until = now_sec.saturating_add(60);
                ((new_until as u64) << 32) | 1
            } else if count >= limit {
                return Err(limited());
            } else {
                ((until_sec as u64) << 32) | u64::from(count + 1)
            };
            match slot.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Ok(()),
                Err(observed) => current = observed,
            }
        }
    }

    /// Lock-free sccache admission: no per-org mutex, no artificial 8-concurrency cap,
    /// and no blocking wait queue.
    pub(crate) async fn admit_sccache(
        self: &std::sync::Arc<Self>,
        _org: &str,
        _write: bool,
    ) -> Result<Admission, ApiError> {
        self.sccache_active.fetch_add(1, Ordering::Relaxed);
        let active: *const AtomicUsize = &self.sccache_active;
        Ok(Admission {
            active,
            _keepalive: self.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Arc, time::Duration};

    #[test]
    fn caller_windows_boundaries_and_memory() {
        let limits = ProtocolLimits::default();
        let now = limits.start;
        for kind in [
            CallerLimit::Push,
            CallerLimit::Read,
            CallerLimit::Management,
        ] {
            let actor = slot_index(kind, "actor");
            let other = slot_index(kind, "other");
            for _ in 0..kind.requests() {
                limits.check_at(kind, actor, now).unwrap();
            }
            let error = limits.check_at(kind, actor, now).unwrap_err();
            assert_eq!(error.status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(error.headers[header::RETRY_AFTER], "60");
            assert_eq!(
                error.message,
                "Too many requests: slow down, and retry in 60 seconds"
            );
            limits.check_at(kind, other, now).unwrap();
            assert!(
                limits
                    .check_at(kind, actor, now + Duration::from_secs(59))
                    .is_err()
            );
            limits
                .check_at(kind, actor, now + Duration::from_secs(60))
                .unwrap();
        }
    }

    #[tokio::test]
    async fn sccache_admission_is_lock_free_and_unbounded() {
        let limits = Arc::new(ProtocolLimits::default());
        let mut active = Vec::new();
        for _ in 0..128 {
            active.push(limits.admit_sccache("alpha", true).await.unwrap());
        }
        assert_eq!(limits.sccache_active.load(Ordering::Relaxed), 128);
        drop(active);
        assert_eq!(limits.sccache_active.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn router_rejects_before_database_or_body_work() {
        use axum::{
            body::{Body, to_bytes},
            http::Request,
        };
        use tower::ServiceExt;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://localhost/unused")
            .unwrap();
        pool.close().await;
        let store = Arc::new(object_store::memory::InMemory::new());
        let state = crate::AppState::new(
            pool,
            crate::config::Config {
                shared_auth_token: Some("legacy-secret".into()),
                ..Default::default()
            },
            crate::storage::Storage::from_stores(store.clone(), store),
            reqwest::Client::new(),
        )
        .unwrap();
        for _ in 0..6000 {
            state
                .protocol_limits
                .check(CallerLimit::Push, "legacy")
                .unwrap();
        }
        let app = crate::router(state.clone());
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/_api/v1/get-missing-paths")
                    .header(
                        snowstead_protocol::PROTOCOL_VERSION_HEADER,
                        snowstead_protocol::PROTOCOL_VERSION.to_string(),
                    )
                    .header("authorization", "Bearer legacy-secret")
                    .body(Body::from("not JSON"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "60");
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"error":"Too many requests: slow down, and retry in 60 seconds"})
        );
    }
}
