#![cfg_attr(feature = "profiling", recursion_limit = "256")]

// Pair hotpath's lifecycle counters with its inclusive wall-time measurements:
// future poll time alone excludes SQL/pool/lock waits, and a handler returning
// a streaming body does not measure that body's subsequent lifetime.
#[cfg(feature = "profiling")]
pub(crate) use hotpath::measure_block as profile_block;
macro_rules! profile_future {
    ($value:expr, label = $label:literal) => {{
        let value = $value;
        #[cfg(feature = "observability")]
        let value = crate::observability::future(value, $label);
        #[cfg(feature = "profiling")]
        let value = Box::pin(hotpath::functions::measure_async(
            $label,
            hotpath::future!(value, label = $label),
        ));
        value
    }};
}
macro_rules! profile_stream {
    ($value:expr, label = $label:literal) => {{
        let value = $value;
        #[cfg(feature = "observability")]
        let value = crate::observability::stream(value, $label);
        #[cfg(feature = "profiling")]
        let guard = hotpath::functions::build_measurement_guard_block($label, false);
        #[cfg(feature = "profiling")]
        let value = hotpath::stream!(
            futures_util::StreamExt::map(value, move |item| {
                let _ = &guard;
                item
            }),
            label = $label
        );
        value
    }};
}
pub(crate) use {profile_future, profile_stream};
// Disabled builds expand to the original expression, not even evaluating a label.
#[cfg(not(feature = "profiling"))]
macro_rules! profile_block {
    ($label:literal, $value:expr) => {
        $value
    };
}
#[cfg(not(feature = "profiling"))]
pub(crate) use profile_block;

mod app;
mod artifacts;
pub mod auth;
pub mod authz;
pub mod bazel;
mod cache;
mod cache_host;
pub mod capacity;
pub mod cdn;
pub mod config;
mod db;
pub mod error;
mod go;
mod lifecycle;
mod maintenance;
mod management;
mod management_auth;
mod management_policy;
pub mod migrations;
mod native;
mod nix;
#[cfg(feature = "observability")]
pub mod observability;
mod protocol_policy;
mod push_job_worker;
mod push_jobs;
mod reads;
pub mod runtime;
mod sccache;
pub mod signing;
mod signing_management;
pub mod storage;
mod uploads;
mod wake;
mod wire;

pub use app::{AppState, router, serve, serve_router};

/// Profiling lifecycle guard (verification profiling is handled directly by `hotpath`).
#[cfg(feature = "profiling")]
pub struct NativeProfile {
    _private: (),
}

#[cfg(feature = "profiling")]
impl NativeProfile {
    /// # Safety
    /// Retained for API compatibility; profiling is managed by `hotpath`.
    pub unsafe fn start() -> Self {
        Self { _private: () }
    }
}
