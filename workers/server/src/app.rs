use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::any,
};
use serde_json::json;
use sqlx::PgPool;
use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::Notify;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// Lock-free bounded concurrency / memory budget counter backed by `AtomicUsize`
/// CAS and `Notify` (zero `Semaphore` or `Mutex`).
pub(crate) struct AtomicSlots {
    available: AtomicUsize,
    notify: Notify,
}

pub(crate) struct SlotGuard {
    slots: Arc<AtomicSlots>,
    count: usize,
}

impl AtomicSlots {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            available: AtomicUsize::new(capacity),
            notify: Notify::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.available.load(Ordering::Acquire)
    }

    pub(crate) fn try_acquire_owned(self: Arc<Self>) -> Result<SlotGuard, ()> {
        self.try_acquire_many_owned(1)
    }

    pub(crate) fn try_acquire_many_owned(self: Arc<Self>, n: usize) -> Result<SlotGuard, ()> {
        if n == 0 {
            return Ok(SlotGuard {
                slots: self,
                count: 0,
            });
        }
        let mut current = self.available.load(Ordering::Acquire);
        loop {
            if current < n {
                return Err(());
            }
            match self.available.compare_exchange_weak(
                current,
                current - n,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(SlotGuard {
                        slots: self,
                        count: n,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    pub(crate) async fn acquire_owned(self: Arc<Self>) -> Result<SlotGuard, ()> {
        if let Ok(guard) = self.clone().try_acquire_owned() {
            return Ok(guard);
        }
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            // Register waiter before re-checking availability to prevent lost wakeups.
            notified.as_mut().enable();
            if let Ok(guard) = self.clone().try_acquire_owned() {
                return Ok(guard);
            }
            notified.await;
        }
    }
}

impl SlotGuard {
    pub(crate) fn merge(&mut self, mut other: SlotGuard) {
        debug_assert!(Arc::ptr_eq(&self.slots, &other.slots));
        self.count += other.count;
        other.count = 0;
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.count > 0 {
            self.slots
                .available
                .fetch_add(self.count, Ordering::Release);
            if self.count == 1 {
                self.slots.notify.notify_one();
            } else {
                self.slots.notify.notify_waiters();
            }
        }
    }
}

use crate::{
    cdn,
    config::Config,
    error::{ApiError, json_response},
    maintenance, management, protocol_policy, storage,
};

/// Round-robin collection of dedicated read-replica pools shared across
/// cloned `AppState` handles.
#[derive(Clone, Default)]
struct ReadPools {
    pools: Arc<[PgPool]>,
    next: Arc<AtomicUsize>,
}

impl ReadPools {
    fn new(pools: Vec<PgPool>) -> Self {
        Self {
            pools: pools.into(),
            next: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn next(&self) -> Option<&PgPool> {
        match self.pools.len() {
            0 => None,
            1 => Some(&self.pools[0]),
            len => {
                let index = self.next.fetch_add(1, Ordering::Relaxed) % len;
                Some(&self.pools[index])
            }
        }
    }

    fn as_slice(&self) -> &[PgPool] {
        &self.pools
    }
}

#[derive(Clone)]
pub struct AppState {
    pub(crate) pool: PgPool,
    /// Pool for explicitly stale-tolerant reads; shares the primary by default.
    pub read_pool: PgPool,
    read_pools: ReadPools,
    has_read_replica: bool,
    pub(crate) config: Arc<Config>,
    pub(crate) http: reqwest::Client,
    pub(crate) tasks: TaskTracker,
    finalization_stop: CancellationToken,
    finalization_started: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) storage: storage::Storage,
    pub(crate) upstream_slots: Arc<AtomicSlots>,
    pub(crate) protocol_limits: Arc<protocol_policy::ProtocolLimits>,
    pub(crate) verification_slots: Arc<AtomicSlots>,
    pub(crate) preparation_slots: Arc<AtomicSlots>,
    pub(crate) manifest_slots: Arc<AtomicSlots>,
    /// Organizations whose retained usage may have grown since eviction.
    pub(crate) evictions: Arc<crate::capacity::Wakes>,
    /// Sent after a commit that makes a finalization batch runnable.
    pub(crate) finalizations: Arc<crate::wake::Wake>,
    /// Sent after a commit that leaves a push job a candidate to publish.
    pub(crate) publications: Arc<crate::wake::Wake>,
    /// Bazel generations whose objects or targets may have changed since
    /// they were swept.
    pub(crate) bazel: Arc<crate::bazel::Sweeps>,
    /// Lock-free coalescing flusher for private transfer bandwidth rows.
    pub(crate) bandwidth: Arc<crate::cache::BandwidthMeter>,
    /// Lock-free coalescing flusher for API token `last_used_at` telemetry.
    pub(crate) token_uses: Arc<crate::auth::TokenUseMeter>,
    /// Lock-free coalescing flusher for Nix `published_paths.last_accessed_at` telemetry.
    pub(crate) nix_accesses: Arc<crate::reads::NixAccessMeter>,
    /// Lock-free coalescing flusher for Go/sccache `last_accessed_at` telemetry.
    pub(crate) artifact_accesses: Arc<crate::artifacts::ArtifactAccessMeter>,
    /// Single-flight background compactor for `nix_cache_usage_deltas`.
    pub(crate) totals: Arc<crate::cache::TotalsCompactor>,
    /// How long an idle worker sleeps before it looks without being woken.
    pub(crate) idle_period: Duration,
    pub(crate) cdn: Option<Arc<dyn cdn::PurgeTransport>>,
    proxy_ips: Arc<[IpAddr]>,
}

#[cfg_attr(feature = "profiling", hotpath::measure_all)]
impl AppState {
    /// Validate configuration once and own the supplied shared services.
    pub fn new(
        pool: PgPool,
        config: Config,
        mut storage: storage::Storage,
        http: reqwest::Client,
    ) -> anyhow::Result<Self> {
        config.resources.validate()?;
        config.push_jobs.validate()?;
        storage.configure_limits(&config.resources);
        cdn::validate_config(&config)?;
        crate::cache_host::validate_config(&config)?;
        let proxy_ips = config
            .trusted_proxy_ips
            .split_whitespace()
            .map(str::parse::<IpAddr>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                anyhow::anyhow!(
                    "TRUSTED_PROXY_IPS must contain IP addresses separated by whitespace"
                )
            })?;
        Ok(Self {
            cdn: None,
            read_pool: pool.clone(),
            read_pools: ReadPools::default(),
            has_read_replica: false,
            evictions: Arc::default(),
            finalizations: Arc::default(),
            publications: Arc::default(),
            bazel: Arc::default(),
            bandwidth: Arc::default(),
            token_uses: Arc::default(),
            nix_accesses: Arc::default(),
            artifact_accesses: Arc::default(),
            totals: Arc::default(),
            idle_period: crate::wake::FALLBACK,
            pool,
            storage,
            verification_slots: Arc::new(AtomicSlots::new(config.resources.verifications)),
            // Bound preparations and part transfers waiting to record receipts.
            // Allow one eight-member batch per verifier across both stages.
            preparation_slots: Arc::new(AtomicSlots::new(config.resources.verifications * 8)),
            // Manifest parsing must not consume upload or verifier admission.
            manifest_slots: Arc::new(AtomicSlots::new(4)),
            config: Arc::new(config),
            http,
            tasks: TaskTracker::new(),
            finalization_stop: CancellationToken::new(),
            finalization_started: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            upstream_slots: Arc::new(AtomicSlots::new(4)),
            protocol_limits: Arc::default(),
            proxy_ips: proxy_ips.into(),
        })
    }

    /// Attach an invalidation provider before starting requests or workers.
    /// Core owns the durable queue and drains it before shutdown.
    pub fn with_cdn(mut self, transport: Arc<dyn cdn::PurgeTransport>) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !self.config.public_cache_origin.is_empty(),
            "CDN purging requires a public cache origin"
        );
        self.cdn = Some(transport);
        Ok(self)
    }

    /// Change, before starting workers, how long an idle one sleeps before it
    /// looks for work nothing in this process announced. Thirty seconds by
    /// default. Work this process commits is picked up without it.
    pub fn with_idle_period(mut self, period: Duration) -> Self {
        self.idle_period = period;
        self
    }

    /// Change, before starting workers or requests, how soon one Bazel sweep
    /// pass may follow another, and how often every generation is swept
    /// unasked. A minute and an hour by default.
    pub fn with_bazel_sweep_periods(mut self, settle: Duration, fallback: Duration) -> Self {
        self.bazel = Arc::new(crate::bazel::Sweeps::new(settle, fallback));
        self
    }

    /// Start the durable multipart consumers once. Tower hosts and tests use
    /// this same lifecycle as serve(), rather than a request-local shortcut.
    pub fn start_upload_finalizers(&self) -> CancellationToken {
        if self
            .finalization_started
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            return self.finalization_stop.clone();
        }
        for _ in 0..self.config.resources.verifications.clamp(1, 4) {
            self.tasks.spawn(crate::uploads::run_finalizations(
                self.clone(),
                self.finalization_stop.clone(),
            ));
        }
        self.finalization_stop.clone()
    }

    /// Token cancelled when `finish_background` begins draining tracked tasks.
    pub(crate) fn shutdown_token(&self) -> CancellationToken {
        self.finalization_stop.clone()
    }

    /// Select a read pool, round-robining across configured read replicas and
    /// falling back to `read_pool` (primary by default) when none are set.
    pub fn read_pool(&self) -> &PgPool {
        self.read_pools.next().unwrap_or(&self.read_pool)
    }

    /// Whether dedicated read replica pool(s) are configured on this state.
    pub fn has_read_replica(&self) -> bool {
        self.has_read_replica
    }

    /// Configure one or more dedicated read replica pools for round-robin reads.
    pub fn set_read_pools(&mut self, pools: Vec<PgPool>) {
        if pools.is_empty() {
            self.pin_reads_to_primary();
            return;
        }
        self.read_pool = pools[0].clone();
        self.read_pools = ReadPools::new(pools);
        self.has_read_replica = true;
    }

    /// Pin all read-pool queries on this state handle back to the primary pool.
    pub fn pin_reads_to_primary(&mut self) {
        self.read_pool = self.pool.clone();
        self.read_pools = ReadPools::default();
        self.has_read_replica = false;
    }

    /// Stop discovery, then finish tracked work without closing shared SQL.
    pub async fn finish_background(&self) {
        self.finalization_stop.cancel();
        self.tasks.close();
        self.tasks.wait().await;
    }
}

/// Serve until shutdown, then drain requests and background work before SQL.
#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn serve(
    listener: tokio::net::TcpListener,
    state: AppState,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let routes = router(state.clone());
    serve_router(listener, state, routes, shutdown).await
}

/// Host composed routers with the cache's workers and graceful shutdown.
/// The routes must contain `router(state.clone())` and use this same state.
pub async fn serve_router(
    listener: tokio::net::TcpListener,
    state: AppState,
    routes: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let retry_stop = CancellationToken::new();
    state
        .tasks
        .spawn(maintenance::drain(state.clone(), retry_stop.clone()));
    state
        .tasks
        .spawn(crate::bazel::maintain(state.clone(), retry_stop.clone()));
    state.start_upload_finalizers();
    state.tasks.spawn(crate::capacity::run(
        state.clone(),
        retry_stop.clone(),
        Duration::from_secs(10 * 60),
    ));
    for _ in 0..state.config.push_jobs.publication_workers {
        let worker_state = state.clone();
        let stopped = retry_stop.clone();
        state
            .tasks
            .spawn(crate::push_job_worker::run(worker_state, stopped));
    }
    // Runs without a CDN too: the outbox still fills and must be retired.
    state
        .tasks
        .spawn(cdn::run_edge(state.clone(), retry_stop.clone()));
    if state.cdn.is_some() {
        let retry_state = state.clone();
        let stopped = retry_stop.clone();
        state.tasks.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = stopped.cancelled() => break,
                    _ = interval.tick() => {
                        tokio::select! {
                            _ = stopped.cancelled() => break,
                            result = cdn::retry(&retry_state) => {
                                if result.is_err() { tracing::warn!("CDN purge backlog retained for retry"); }
                            }
                        }
                    }
                }
            }
        });
    }
    let maintenance_state = state.clone();
    let stopped = retry_stop.clone();
    state.tasks.spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(6 * 60 * 60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = stopped.cancelled() => break,
                _ = interval.tick() => {
                    // Finish in-flight cleanup before releasing its fences or
                    // closing SQL. Shutdown only interrupts between full runs.
                    if maintenance::run(&maintenance_state).await.is_err() {
                        tracing::warn!("Maintenance failed; durable cleanup remains for retry");
                    }
                }
            }
        }
    });
    let served = serve_http(listener, routes, shutdown).await;
    retry_stop.cancel();
    state.finish_background().await;
    for pool in state.read_pools.as_slice() {
        pool.close().await;
    }
    state.read_pool.close().await;
    state.pool.close().await;
    served
}

/// Serve HTTP/1.1 and HTTP/2 (including Bazel gRPC) with `TCP_NODELAY`,
/// adaptive HTTP/2 flow-control windows, 4 MiB initial stream window, and
/// 16 MiB initial connection window.
async fn serve_http(
    listener: tokio::net::TcpListener,
    routes: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    use hyper_util::{
        rt::{TokioExecutor, TokioIo},
        server::{conn::auto::Builder, graceful::GracefulShutdown},
        service::TowerToHyperService,
    };
    use tower::ServiceExt;

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http2()
        .enable_connect_protocol()
        .adaptive_window(true)
        .initial_stream_window_size(4 * 1024 * 1024)
        .initial_connection_window_size(16 * 1024 * 1024);

    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, remote_addr) = match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::warn!(%error, "Accepting TCP connection failed");
                        continue;
                    }
                };
                // Streamed response chunks must not wait for delayed ACKs.
                if let Err(error) = stream.set_nodelay(true) {
                    tracing::warn!(%error, "Setting TCP_NODELAY failed");
                }
                let service = routes.clone().map_request(
                    move |mut request: axum::http::Request<hyper::body::Incoming>| {
                        request.extensions_mut().insert(ConnectInfo(remote_addr));
                        request.map(Body::new)
                    },
                );
                let conn = builder.serve_connection_with_upgrades(
                    TokioIo::new(stream),
                    TowerToHyperService::new(service),
                );
                let fut = graceful.watch(conn.into_owned());
                tokio::spawn(async move {
                    if let Err(error) = fut.await {
                        tracing::debug!(%error, "HTTP connection ended with error");
                    }
                });
            }
            _ = &mut shutdown => break,
        }
    }
    graceful.shutdown().await;
    Ok(())
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub fn router(state: AppState) -> Router {
    let router = Router::new()
        .route(
            "/",
            any(|| async {
                json_response(
                    StatusCode::OK,
                    json!({ "service": "snowstead", "status": "ok" }),
                )
            }),
        )
        .route("/healthz", any(health))
        .route(
            snowstead_protocol::routes::PROTOCOL,
            axum::routing::get(crate::wire::info),
        )
        .route(
            snowstead_protocol::routes::AUTH_STATUS,
            axum::routing::get(crate::auth::status),
        )
        .merge(crate::nix::router(state.clone()))
        .merge(crate::go::router())
        .merge(crate::sccache::router())
        .merge(crate::bazel::router(state.clone()))
        .merge(crate::cache_host::product_routes(state.clone()))
        .merge(management::router(state.clone()))
        .route("/_api/v1", any(api_not_found))
        .route("/_api/v1/{*unmatched}", any(api_not_found))
        .fallback(crate::reads::handle)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            crate::cache_host::ingress,
        ))
        .layer(middleware::from_fn(head_response));
    #[cfg(feature = "observability")]
    let router = router.layer(middleware::from_fn(observe_request));
    router.with_state(state)
}

#[cfg(feature = "observability")]
async fn observe_request(request: Request, next: Next) -> Response {
    let observation = crate::observability::RequestObservation::new(&request);
    let response =
        tracing::Instrument::instrument(next.run(request), observation.span.clone()).await;
    observation.response(response)
}

async fn api_not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "Not Found")
}

async fn head_response(request: Request, next: Next) -> Response {
    let head = request.method() == Method::HEAD;
    let mut response = next.run(request).await;
    // Keep 304's unknown-size empty body so Axum doesn't synthesize a zero
    // Content-Length for a nonempty representation. Other HEADs are bodyless.
    if head && response.status() != StatusCode::NOT_MODIFIED {
        *response.body_mut() = axum::body::Body::empty();
    }
    response
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn health(State(state): State<AppState>) -> Response {
    let ok = crate::profile_future!(
        sqlx::query_scalar!(
            r#"
            SELECT id
            FROM orgs
            WHERE id = 'default'
            "#
        )
        .fetch_optional(&state.pool),
        label = "app.health_sql"
    )
    .await
    .is_ok();
    json_response(
        if ok {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        json!({ "ok": ok, "service": "snowstead" }),
    )
}

/// Forwarded addresses are authoritative only from explicitly trusted peers.
pub(crate) fn client_ip(state: &AppState, request: &Request) -> Option<String> {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()?
        .0
        .ip();
    if state.proxy_ips.contains(&peer) {
        // The authenticated ingress must replace these, not append arbitrary
        // client headers. Reject chains rather than guessing which hop to use.
        for name in ["cf-connecting-ip", "x-forwarded-for"] {
            if let Some(ip) = request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<IpAddr>().ok())
            {
                return Some(ip.to_string());
            }
        }
    }
    Some(peer.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use object_store::memory::InMemory;
    use tower::ServiceExt;

    fn state() -> AppState {
        AppState::new(
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://localhost/unused")
                .unwrap(),
            Config {
                admin_secret: "test-admin-secret".into(),
                ..Default::default()
            },
            storage::Storage::from_stores(Arc::new(InMemory::new()), Arc::new(InMemory::new())),
            reqwest::Client::new(),
        )
        .unwrap()
    }

    fn request(path: &str) -> Request<Body> {
        Request::builder().uri(path).body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn outstanding_responses_do_not_reject_other_requests() {
        let app = router(state());
        let mut responses = Vec::new();
        // Exceed the former default cap while retaining every response body.
        for _ in 0..1025 {
            let response = app.clone().oneshot(request("/")).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            responses.push(response);
        }
        assert_eq!(
            app.oneshot(request("/_api/v1/admin/caches"))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn protocol_versions_are_advertised_and_checked_before_authentication() {
        use snowstead_protocol::{PROTOCOL_VERSION_HEADER, ProtocolInfo};
        let app = router(state());
        let response = app
            .clone()
            .oneshot(request(snowstead_protocol::routes::PROTOCOL))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<ProtocolInfo>(&body).unwrap(),
            ProtocolInfo::current()
        );
        let send = |version: Option<&str>| {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(snowstead_protocol::routes::MISSING_PATHS);
            if let Some(version) = version {
                request = request.header(PROTOCOL_VERSION_HEADER, version);
            }
            app.clone().oneshot(request.body(Body::empty()).unwrap())
        };
        // Only current clients reach authentication. Old and missing versions
        // are rejected before credentials or request bodies are considered.
        for version in [Some("2")] {
            let response = send(version).await.unwrap();
            assert!(
                matches!(
                    response.status(),
                    StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                ),
                "{}",
                response.status()
            );
            assert_eq!(response.headers()[PROTOCOL_VERSION_HEADER], "2");
        }
        for version in [None, Some("1")] {
            assert_eq!(
                send(version).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
        assert_eq!(
            send(Some("99")).await.unwrap().status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn read_pools_round_robin_and_pin_to_primary() {
        let mut state = state();
        assert!(!state.has_read_replica());
        assert_eq!(state.read_pool().connect_options().get_host(), "localhost");

        let replica = |host: &str| {
            sqlx::postgres::PgPoolOptions::new()
                .connect_lazy(&format!("postgres://{host}/unused"))
                .unwrap()
        };
        state.set_read_pools(vec![
            replica("replica-1.test"),
            replica("replica-2.test"),
            replica("replica-3.test"),
        ]);
        assert!(state.has_read_replica());
        assert_eq!(
            state.read_pool.connect_options().get_host(),
            "replica-1.test"
        );

        let mut cloned = state.clone();
        let observed: Vec<String> = [
            state.read_pool(),
            cloned.read_pool(),
            state.read_pool(),
            cloned.read_pool(),
            state.read_pool(),
            cloned.read_pool(),
        ]
        .into_iter()
        .map(|pool| pool.connect_options().get_host().to_owned())
        .collect();
        assert_eq!(
            observed,
            vec![
                "replica-1.test",
                "replica-2.test",
                "replica-3.test",
                "replica-1.test",
                "replica-2.test",
                "replica-3.test",
            ]
        );

        cloned.pin_reads_to_primary();
        assert!(!cloned.has_read_replica());
        assert_eq!(cloned.read_pool().connect_options().get_host(), "localhost");
        assert_eq!(cloned.read_pool.connect_options().get_host(), "localhost");
        assert!(state.has_read_replica());
    }
}
