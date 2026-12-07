//! Public CDN invalidation. Jobs live in the private bucket, never SQL.
use std::{
    collections::HashSet,
    sync::{
        OnceLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::{io::AsyncReadExt, time::Instant};

use crate::{AppState, cache, config::Config, error::ApiError};

const PREFIX: &str = "cdn-purges/";
const MAX_HASHES: usize = 10_000;
const MAX_JOB_BYTES: u64 = 1024 * 1024;
const INTERVAL: Duration = Duration::from_millis(125);
// One sweep reads at most this many queued jobs, and stops early once the
// provider itself has failed this many of them.
const SWEEP_PAGE: usize = 100;
const SWEEP_PAGES: usize = 10;
const SWEEP_PROVIDER_FAILURES: usize = 3;
const DISPATCH_LIMIT: usize = 4;
static DISPATCH_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SWEEPING: AtomicBool = AtomicBool::new(false);
static PACE_EPOCH: OnceLock<Instant> = OnceLock::new();
static NEXT_ALLOWED_MS: AtomicU64 = AtomicU64::new(0);

struct DispatchGuard;

impl DispatchGuard {
    fn try_acquire() -> Option<Self> {
        DISPATCH_ACTIVE
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < DISPATCH_LIMIT).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for DispatchGuard {
    fn drop(&mut self) {
        DISPATCH_ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

struct SweepGuard;

impl SweepGuard {
    fn try_acquire() -> Option<Self> {
        SWEEPING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for SweepGuard {
    fn drop(&mut self) {
        SWEEPING.store(false, Ordering::Release);
    }
}

/// Lock-free request pacing: atomically reserves the next 125ms slot and sleeps
/// outside any lock.
async fn pace_request() {
    let epoch = *PACE_EPOCH.get_or_init(Instant::now);
    let interval_ms = INTERVAL.as_millis() as u64;
    let now_ms = Instant::now().saturating_duration_since(epoch).as_millis() as u64;
    let mut slot_ms = 0u64;
    let _ = NEXT_ALLOWED_MS.try_update(Ordering::AcqRel, Ordering::Acquire, |next| {
        slot_ms = next.max(now_ms);
        Some(slot_ms.saturating_add(interval_ms))
    });
    if slot_ms > now_ms {
        tokio::time::sleep_until(epoch + Duration::from_millis(slot_ms)).await;
    }
}

/// Provider-neutral result of one invalidation request. Provider credentials,
/// response parsing, and endpoints belong to the embedding application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PurgeOutcome {
    Succeeded,
    Retryable { retry_after: Option<String> },
    Refused,
}

pub trait PurgeTransport: Send + Sync {
    fn send(&self, targets: Value) -> BoxFuture<'_, Result<PurgeOutcome, ()>>;
}

/// On-disk JSON shape of a durable purge job (preserved for backward
/// compatibility with queued jobs).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawJob {
    #[serde(default)]
    cache_path: String,
    #[serde(default)]
    hashes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retry_at: Option<u64>,
    // Absent in existing TypeScript jobs, which always target narinfo URLs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    whole_cache: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    files: Option<Vec<String>>,
}

/// Validated target of a durable purge job.
#[derive(Clone, Debug, PartialEq, Eq)]
enum PurgeTarget {
    WholeCache {
        cache_path: String,
    },
    Narinfos {
        cache_path: String,
        hashes: Vec<String>,
    },
    Files(Vec<String>),
}

impl RawJob {
    fn into_job(self) -> Result<Job, ApiError> {
        let mut valid = match &self.files {
            Some(files) if !self.whole_cache && self.hashes.is_empty() => files_job(files)?,
            Some(_) => return Err(invalid_job()),
            None => job(
                &self.cache_path,
                if self.whole_cache {
                    None
                } else {
                    Some(&self.hashes)
                },
            )?,
        };
        valid.retry_at = self.retry_at;
        Ok(valid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Job {
    target: PurgeTarget,
    retry_at: Option<u64>,
}

impl Job {
    fn to_raw(&self) -> RawJob {
        match &self.target {
            PurgeTarget::WholeCache { cache_path } => RawJob {
                cache_path: cache_path.clone(),
                hashes: Vec::new(),
                retry_at: self.retry_at,
                whole_cache: true,
                files: None,
            },
            PurgeTarget::Narinfos { cache_path, hashes } => RawJob {
                cache_path: cache_path.clone(),
                hashes: hashes.clone(),
                retry_at: self.retry_at,
                whole_cache: false,
                files: None,
            },
            PurgeTarget::Files(files) => RawJob {
                cache_path: String::new(),
                hashes: Vec::new(),
                retry_at: self.retry_at,
                whole_cache: false,
                files: Some(files.clone()),
            },
        }
    }
}

pub fn validate_config(config: &Config) -> anyhow::Result<()> {
    if !config.public_cache_origin.is_empty() {
        let cdn = origin(&config.public_cache_origin)?;
        if !config.public_url.is_empty() {
            let public = reqwest::Url::parse(&config.public_url)
                .map_err(|_| anyhow::anyhow!("Invalid public URL"))?;
            anyhow::ensure!(
                public.origin() != cdn.origin(),
                "Public URL and public cache origin must use different origins"
            );
        }
    }
    Ok(())
}

fn origin(value: &str) -> anyhow::Result<reqwest::Url> {
    let invalid = || {
        anyhow::anyhow!(
            "Public cache origin must be HTTPS (or loopback HTTP), without credentials, path, query, or fragment"
        )
    };
    let url = reqwest::Url::parse(value).map_err(|_| invalid())?;
    let host = url.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    // Check the raw path too: URL parsing normalizes dot segments away.
    let authority = value.split_once("://").ok_or_else(invalid)?.1;
    let raw_path = authority.find('/').map(|i| &authority[i..]).unwrap_or("");
    if host.is_empty()
        || !(url.scheme() == "https" || url.scheme() == "http" && loopback)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(raw_path, "" | "/")
        || value.contains('\\')
        || value.bytes().any(|b| b.is_ascii_whitespace())
        || authority.contains('@')
    {
        return Err(invalid());
    }
    Ok(url)
}

fn enabled(state: &AppState) -> bool {
    state.cdn.is_some()
}

fn invalid_job() -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "Invalid CDN purge input")
}
fn storage_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "CDN purge queue operation failed",
    )
}
fn provider_error() -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "CDN purge request failed")
}

fn job(path: &str, hashes: Option<&[String]>) -> Result<Job, ApiError> {
    if path.len() > 256
        || path.split('/').count() > 2
        || path.split('/').any(|s| {
            s.is_empty()
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
    {
        return Err(invalid_job());
    }
    let mut seen = HashSet::new();
    let mut unique = Vec::new();
    if let Some(hashes) = hashes {
        if hashes.len() > MAX_HASHES {
            return Err(invalid_job());
        }
        for hash in hashes {
            if !cache::nix32_hash(hash) {
                return Err(invalid_job());
            }
            if seen.insert(hash) {
                unique.push(hash.clone());
            }
        }
    }
    let target = if hashes.is_none() {
        PurgeTarget::WholeCache {
            cache_path: path.to_owned(),
        }
    } else {
        PurgeTarget::Narinfos {
            cache_path: path.to_owned(),
            hashes: unique,
        }
    };
    Ok(Job {
        target,
        retry_at: None,
    })
}

fn files_job(keys: &[String]) -> Result<Job, ApiError> {
    if keys.len() > MAX_HASHES || keys.iter().map(String::len).sum::<usize>() > 512 * 1024 {
        return Err(invalid_job());
    }
    let mut seen = HashSet::new();
    let mut files = Vec::new();
    for key in keys {
        if key.len() > 1024
            || key.split('/').any(|s| {
                matches!(s, "" | "." | "..")
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(invalid_job());
        }
        if seen.insert(key) {
            files.push(key.clone());
        }
    }
    Ok(Job {
        target: PurgeTarget::Files(files),
        retry_at: None,
    })
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn schedule_cache(state: &AppState, path: &str) -> Result<(), ApiError> {
    if !enabled(state) {
        return Ok(());
    }
    schedule(state, job(path, None)?).await
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn schedule(state: &AppState, job: Job) -> Result<(), ApiError> {
    let key = format!("{PREFIX}{:016}-{}", now(), uuid::Uuid::now_v7());
    save(state, &key, &job).await?;
    // Saturation leaves durable work for the next sweep instead of creating
    // unbounded tasks waiting for admission.
    if let Some(permit) = DispatchGuard::try_acquire() {
        let state = state.clone();
        state.tasks.clone().spawn(async move {
            let _permit = permit;
            if finish(&state, &key, job, state.cdn.as_deref().unwrap())
                .await
                .is_err()
            {
                tracing::warn!("CDN purge queued for retry");
            }
        });
    }
    Ok(())
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn purge(
    state: &AppState,
    path: &str,
    hashes: Option<&[String]>,
) -> Result<(), ApiError> {
    if !enabled(state) {
        return Ok(());
    }
    execute(state, &job(path, hashes)?, state.cdn.as_deref().unwrap())
        .await
        .map_err(|_| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "the CDN refused the purge; try again shortly",
            )
        })
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
pub async fn retry(state: &AppState) -> Result<usize, ApiError> {
    if !enabled(state) {
        return Ok(0);
    }
    retry_with(state, state.cdn.as_deref().unwrap()).await
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn retry_with(state: &AppState, transport: &dyn PurgeTransport) -> Result<usize, ApiError> {
    let Some(_guard) = SweepGuard::try_acquire() else {
        return Ok(0);
    };
    let mut completed = 0;
    let mut budget = MAX_HASHES;
    // A job which cannot be read, parsed, or purged stays queued and fails the
    // sweep, but does not end it: the oldest key must never decide whether
    // newer purges run at all.
    let mut failure = None;
    let mut unhealthy = 0;
    let mut cursor: Option<String> = None;
    'sweep: for _ in 0..SWEEP_PAGES {
        let keys = state
            .storage
            .list(
                true,
                PREFIX.trim_end_matches('/'),
                cursor.as_deref(),
                SWEEP_PAGE,
            )
            .await
            .map_err(|_| storage_error())?;
        // Stuck jobs sort first. Read past a full page of them.
        let full = keys.len() == SWEEP_PAGE;
        cursor = keys.last().cloned();
        for key in keys {
            if !key.starts_with(PREFIX) {
                continue;
            }
            let valid = match pending(state, &key).await {
                Ok(Some(valid)) => valid,
                Ok(None) => continue,
                Err(error) => {
                    failure = Some(error);
                    continue;
                }
            };
            let cost = match &valid.target {
                PurgeTarget::WholeCache { .. } => 1,
                PurgeTarget::Narinfos { hashes, .. } => hashes.len().max(1),
                PurgeTarget::Files(files) => files.len().max(1),
            };
            if cost > budget {
                break 'sweep;
            }
            budget -= cost;
            match dispatch(state, &key, valid, transport).await {
                Ok(()) => completed += 1,
                Err((error, retryable)) => {
                    failure = Some(error);
                    // A refused job stopped at its first refused request. Do
                    // not let it spend the budget of the jobs behind it.
                    budget += cost - cost.min(100);
                    // Rate limits and provider errors are not about one job:
                    // leave the rest of the backlog for the next sweep.
                    unhealthy += usize::from(retryable);
                    if unhealthy == SWEEP_PROVIDER_FAILURES {
                        break 'sweep;
                    }
                }
            }
        }
        if !full {
            break;
        }
    }
    match failure {
        Some(error) => Err(error),
        None => Ok(completed),
    }
}

/// A due, well-formed job; `None` when it is gone or not due yet.
#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn pending(state: &AppState, key: &str) -> Result<Option<Job>, ApiError> {
    let object = match state.storage.open(true, key).await {
        Ok(object) => object,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(storage_error()),
    };
    let mut bytes = Vec::new();
    object
        .reader
        .take(MAX_JOB_BYTES + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(|_| storage_error())?;
    if bytes.len() as u64 > MAX_JOB_BYTES {
        return Err(storage_error());
    }
    let pending: RawJob = serde_json::from_slice(&bytes).map_err(|_| storage_error())?;
    if pending.retry_at.is_some_and(|at| at > now()) {
        return Ok(None);
    }
    Ok(Some(pending.into_job()?))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn save(state: &AppState, key: &str, job: &Job) -> Result<(), ApiError> {
    let bytes = serde_json::to_vec(&job.to_raw()).map_err(|_| storage_error())?;
    state
        .storage
        .put(true, key, &bytes)
        .await
        .map_err(|_| storage_error())
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn finish(
    state: &AppState,
    key: &str,
    job: Job,
    transport: &dyn PurgeTransport,
) -> Result<(), ApiError> {
    dispatch(state, key, job, transport)
        .await
        .map_err(|(error, _)| error)
}

/// Purge and retire one durable job. The flag tells a failure the provider may
/// recover from (a rate limit, a server error, a timeout) from a refusal.
#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn dispatch(
    state: &AppState,
    key: &str,
    mut job: Job,
    transport: &dyn PurgeTransport,
) -> Result<(), (ApiError, bool)> {
    match execute(state, &job, transport).await {
        Ok(()) => state
            .storage
            .delete(true, key)
            .await
            .map_err(|_| storage_error())
            .map_err(|error| (error, false)),
        Err(failure) => {
            if let Some(at) = failure.retry_at {
                job.retry_at = Some(at);
                save(state, key, &job)
                    .await
                    .map_err(|error| (error, false))?;
            }
            Err((provider_error(), failure.retry_at.is_some()))
        }
    }
}

#[derive(Debug)]
struct Failure {
    retry_at: Option<u64>,
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn execute(
    state: &AppState,
    job: &Job,
    transport: &dyn PurgeTransport,
) -> Result<(), Failure> {
    let base = origin(&state.config.public_cache_origin).map_err(|_| Failure { retry_at: None })?;
    match &job.target {
        PurgeTarget::WholeCache { cache_path } => {
            let host = base
                .as_str()
                .split_once("://")
                .expect("validated origin")
                .1
                .trim_end_matches('/');
            request(
                transport,
                &json!({"prefixes": [format!("{host}/{cache_path}/")]}),
            )
            .await
        }
        PurgeTarget::Narinfos { cache_path, hashes } => {
            let keys: Vec<String> = hashes
                .iter()
                .map(|hash| format!("{cache_path}/{hash}.narinfo"))
                .collect();
            for keys in keys.chunks(100) {
                let files: Vec<_> = keys
                    .iter()
                    .map(|key| format!("{}{key}", base.as_str()))
                    .collect();
                request(transport, &json!({"files": files})).await?;
            }
            Ok(())
        }
        PurgeTarget::Files(keys) => {
            for keys in keys.chunks(100) {
                let files: Vec<_> = keys
                    .iter()
                    .map(|key| format!("{}{key}", base.as_str()))
                    .collect();
                request(transport, &json!({"files": files})).await?;
            }
            Ok(())
        }
    }
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
#[cfg_attr(
    feature = "observability",
    tracing::instrument(
        target = "snowstead_observability",
        skip_all,
        name = "cdn.purge_request"
    )
)]
async fn request(transport: &dyn PurgeTransport, body: &Value) -> Result<(), Failure> {
    for attempt in 0..3 {
        pace_request().await;
        let result =
            tokio::time::timeout(Duration::from_secs(5), transport.send(body.clone())).await;
        let fallback = 1000 * (attempt + 1);
        let (retryable, delay) = match result {
            Ok(Ok(PurgeOutcome::Succeeded)) => return Ok(()),
            Ok(Ok(PurgeOutcome::Retryable { retry_after })) => (
                true,
                retry_after
                    .as_deref()
                    .and_then(retry_delay)
                    .unwrap_or(fallback),
            ),
            Ok(Ok(PurgeOutcome::Refused)) => (false, fallback),
            _ => (true, fallback),
        };
        let failure = Failure {
            retry_at: retryable.then(|| now().saturating_add(delay)),
        };
        if !retryable || attempt == 2 || delay > 2000 {
            return Err(failure);
        }
        tokio::time::sleep(Duration::from_millis(delay)).await;
    }
    unreachable!()
}

/// Whether public Nix reads on organization hosts may be cached at the edge.
/// Only when their invalidations can be delivered: without a purge transport
/// an edge copy could outlive the publication it describes.
pub(crate) fn edge_reads(state: &AppState) -> bool {
    state.cdn.is_some()
        && !state.config.cache_host_suffix.is_empty()
        && EDGE_PURGING.load(std::sync::atomic::Ordering::Relaxed)
}

/// Cleared while purges fail, so a provider outage stops new edge copies
/// instead of letting them outlive changes for their full lifetime.
static EDGE_PURGING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

const EDGE_CHANNEL: &str = "edge_invalidations";
const EDGE_BATCH: i64 = 1000;
/// Fallback wake when a notification is lost, and the longest wait for rows
/// whose purge is deferred.
const EDGE_IDLE: Duration = Duration::from_secs(30);

/// Deliver `edge_invalidations` (migration 0022) until `stopped`. Triggers
/// notify on every change; a dedicated connection listens, so idle costs no
/// queries and published paths stop missing at the edge within moments.
pub(crate) async fn run_edge(state: AppState, stopped: tokio_util::sync::CancellationToken) {
    let mut listener = None;
    let mut backoff = Duration::from_secs(1);
    // Every await observes shutdown: a drain waiting on a busy pool must not
    // hold up a graceful stop. An abandoned drain rolls back; its rows stay.
    loop {
        let drained = tokio::select! {
            _ = stopped.cancelled() => return,
            drained = drain_edge(&state) => drained,
        };
        let wait = match drained {
            Ok(Some(due)) => due,
            Ok(None) => EDGE_IDLE,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    status = err.status.as_u16(),
                    "Edge invalidations retained for retry"
                );
                backoff = (backoff * 2).min(EDGE_IDLE);
                backoff
            }
        };
        if wait.is_zero() {
            continue;
        }
        if listener.is_none() {
            listener = tokio::select! {
                _ = stopped.cancelled() => return,
                listener = edge_listener(&state) => listener,
            };
        }
        let notified = async {
            match listener.as_mut() {
                Some(listener) => listener.recv().await.map(|_| ()),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = stopped.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
            received = notified => {
                if received.is_err() {
                    listener = None;
                } else {
                    backoff = Duration::from_secs(1);
                }
            }
        }
    }
}

async fn edge_listener(state: &AppState) -> Option<sqlx::postgres::PgListener> {
    // A separate one-connection pool: the listener holds its connection for
    // good and must not shrink the request pool.
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .max_lifetime(None)
        .idle_timeout(None)
        .connect_with((*state.pool.connect_options()).clone())
        .await
        .ok()?;
    let mut listener = sqlx::postgres::PgListener::connect_with(&pool).await.ok()?;
    listener.listen(EDGE_CHANNEL).await.ok()?;
    Some(listener)
}

/// Purge one batch of due edge invalidations; `run_edge` calls this. Returns
/// how long until the next row is due: zero when more are due now, `None`
/// when the outbox is empty. A failed purge keeps the whole batch queued.
#[cfg_attr(
    feature = "observability",
    tracing::instrument(target = "snowstead_observability", skip_all, name = "cdn.edge_drain")
)]
pub async fn drain_edge(state: &AppState) -> Result<Option<Duration>, ApiError> {
    let claim_id = uuid::Uuid::now_v7().to_string();
    let rows: Vec<(i64, String, Option<String>, Option<String>)> = sqlx::query_as(
        "UPDATE edge_invalidations \
         SET claim_id = $1, lease_expires_at = now() + INTERVAL '60 seconds' \
         WHERE id IN ( \
             SELECT id FROM edge_invalidations \
             WHERE not_before <= now() \
                 AND (lease_expires_at IS NULL OR lease_expires_at <= now()) \
             ORDER BY not_before, id \
             LIMIT $2 \
         ) \
             AND (lease_expires_at IS NULL OR lease_expires_at <= now()) \
         RETURNING id, host, cache_name, store_path_hash",
    )
    .bind(&claim_id)
    .bind(EDGE_BATCH)
    .fetch_all(&state.pool)
    .await?;
    if !rows.is_empty() {
        let ids: Vec<i64> = rows.iter().map(|row| row.0).collect();
        // Nothing is edge-cached without a transport, so there is nothing to
        // purge; the rows only need retiring.
        if let Some(transport) = state
            .cdn
            .as_deref()
            .filter(|_| !state.config.cache_host_suffix.is_empty())
        {
            let targets = edge_targets(&state.config.cache_host_suffix, &rows);
            for (kind, values) in [
                ("hosts", &targets.hosts),
                ("prefixes", &targets.prefixes),
                ("files", &targets.files),
            ] {
                for chunk in values.chunks(100) {
                    let body =
                        Value::Object([(kind.to_owned(), json!(chunk))].into_iter().collect());
                    if request(transport, &body).await.is_err() {
                        EDGE_PURGING.store(false, std::sync::atomic::Ordering::Relaxed);
                        let _ = sqlx::query(
                            "UPDATE edge_invalidations \
                             SET claim_id = NULL, lease_expires_at = NULL \
                             WHERE id = ANY($1) AND claim_id = $2",
                        )
                        .bind(&ids)
                        .bind(&claim_id)
                        .execute(&state.pool)
                        .await;
                        return Err(provider_error());
                    }
                }
            }
        }
        sqlx::query("DELETE FROM edge_invalidations WHERE id = ANY($1) AND claim_id = $2")
            .bind(&ids)
            .bind(&claim_id)
            .execute(&state.pool)
            .await?;
    }
    let next: Option<f64> = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM min(not_before) - now())::float8 \
         FROM edge_invalidations \
         WHERE lease_expires_at IS NULL OR lease_expires_at <= now()",
    )
    .fetch_one(&state.pool)
    .await?;
    EDGE_PURGING.store(true, std::sync::atomic::Ordering::Relaxed);
    Ok(next.map(|seconds| {
        if rows.len() as i64 == EDGE_BATCH {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(seconds.max(0.0)).min(EDGE_IDLE)
        }
    }))
}

#[derive(Debug, Default, PartialEq, Eq)]
struct EdgeTargets {
    hosts: Vec<String>,
    prefixes: Vec<String>,
    files: Vec<String>,
}

/// Map outbox rows to provider targets, dropping any already covered by a
/// broader one. Names come from validated columns; anything else is skipped.
fn edge_targets(
    suffix: &str,
    rows: &[(i64, String, Option<String>, Option<String>)],
) -> EdgeTargets {
    let host = |slug: &str| format!("{slug}.{suffix}");
    let slug = |name: &str| cache::valid_name(name, cache::SLUG_MAX);
    let name = |name: &str| cache::valid_name(name, cache::NAME_MAX);
    let hosts: std::collections::BTreeSet<&str> = rows
        .iter()
        .filter(|row| row.2.is_none() && slug(&row.1))
        .map(|row| row.1.as_str())
        .collect();
    let caches: std::collections::BTreeSet<(&str, &str)> = rows
        .iter()
        .filter_map(|row| match (&row.2, &row.3) {
            (Some(cache), None) if slug(&row.1) && name(cache) => {
                Some((row.1.as_str(), cache.as_str()))
            }
            _ => None,
        })
        .filter(|(slug, _)| !hosts.contains(slug))
        .collect();
    let files: std::collections::BTreeSet<String> = rows
        .iter()
        .filter_map(|row| match (&row.2, &row.3) {
            (Some(cache), Some(hash))
                if slug(&row.1)
                    && name(cache)
                    && cache::nix32_hash(hash)
                    && !hosts.contains(row.1.as_str())
                    && !caches.contains(&(row.1.as_str(), cache.as_str())) =>
            {
                Some(format!("https://{}/{cache}/{hash}.narinfo", host(&row.1)))
            }
            _ => None,
        })
        .collect();
    EdgeTargets {
        hosts: hosts.into_iter().map(host).collect(),
        prefixes: caches
            .into_iter()
            .map(|(slug, cache)| format!("{}/{cache}/", host(slug)))
            .collect(),
        files: files.into_iter().collect(),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u64::MAX as u128) as u64
}

fn retry_delay(value: &str) -> Option<u64> {
    if let Ok(seconds) = value.trim().parse::<u64>() {
        return Some(seconds.saturating_mul(1000));
    }
    let at = httpdate::parse_http_date(value)
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .min(u64::MAX as u128) as u64;
    Some(at.saturating_sub(now()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Storage;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use object_store::memory::InMemory;
    use std::{collections::VecDeque, sync::Arc};
    use tokio::sync::Mutex;

    // A loopback-only test transport. Production core has no HTTP provider.
    impl PurgeTransport for String {
        fn send(&self, targets: Value) -> BoxFuture<'_, Result<PurgeOutcome, ()>> {
            Box::pin(async move {
                let response = reqwest::Client::new()
                    .post(self)
                    .bearer_auth("secret-test-token")
                    .json(&targets)
                    .send()
                    .await
                    .map_err(|_| ())?;
                let status = response.status();
                let retry_after = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body: Value = response.json().await.map_err(|_| ())?;
                if status.is_success() && body["success"] == true {
                    Ok(PurgeOutcome::Succeeded)
                } else if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                    Ok(PurgeOutcome::Retryable { retry_after })
                } else {
                    Ok(PurgeOutcome::Refused)
                }
            })
        }
    }

    #[derive(Clone)]
    struct Reply {
        status: StatusCode,
        retry: Option<String>,
        delay: Duration,
        body: Value,
    }

    impl Reply {
        fn status(status: StatusCode, retry: Option<&str>) -> Self {
            Self {
                status,
                retry: retry.map(str::to_owned),
                delay: Duration::ZERO,
                body: json!({"success": status.is_success()}),
            }
        }
    }

    #[derive(Default)]
    struct Mock {
        replies: Mutex<VecDeque<Reply>>,
        requests: Mutex<Vec<(Instant, Value)>>,
    }

    struct Server {
        endpoint: String,
        mock: Arc<Mock>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Server {
        async fn new() -> Self {
            async fn handle(
                State(mock): State<Arc<Mock>>,
                headers: HeaderMap,
                Json(body): Json<Value>,
            ) -> (StatusCode, HeaderMap, Json<Value>) {
                assert_eq!(
                    headers.get("authorization").unwrap(),
                    "Bearer secret-test-token"
                );
                mock.requests.lock().await.push((Instant::now(), body));
                let reply = mock
                    .replies
                    .lock()
                    .await
                    .pop_front()
                    .unwrap_or_else(|| Reply::status(StatusCode::OK, None));
                tokio::time::sleep(reply.delay).await;
                let mut headers = HeaderMap::new();
                if let Some(retry) = reply.retry {
                    headers.insert("retry-after", retry.parse().unwrap());
                }
                (reply.status, headers, Json(reply.body))
            }
            let mock = Arc::new(Mock::default());
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let endpoint = format!("http://{}/purge", listener.local_addr().unwrap());
            let app = Router::new()
                .route("/purge", post(handle))
                .with_state(mock.clone());
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            Self {
                endpoint,
                mock,
                task,
            }
        }

        async fn replies(&self, replies: impl IntoIterator<Item = Reply>) {
            self.mock.requests.lock().await.clear();
            self.mock.replies.lock().await.extend(replies);
        }
    }

    fn config() -> Config {
        Config {
            public_cache_origin: "https://cdn.example.test".into(),
            ..Config::default()
        }
    }

    fn state(storage: Storage) -> AppState {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        AppState::new(pool, config(), storage, http)
            .unwrap()
            .with_cdn(Arc::new("http://127.0.0.1:1/".to_owned()))
            .unwrap()
    }

    fn storage() -> Storage {
        Storage::from_stores(Arc::new(InMemory::new()), Arc::new(InMemory::new()))
    }

    fn hash(i: usize) -> String {
        format!("{:032x}", i).replace('e', "z")
    }

    async fn read_job(state: &AppState, key: &str) -> Job {
        let mut bytes = Vec::new();
        state
            .storage
            .open(true, key)
            .await
            .unwrap()
            .reader
            .read_to_end(&mut bytes)
            .await
            .unwrap();
        let raw: RawJob = serde_json::from_slice(&bytes).unwrap();
        raw.into_job().unwrap()
    }

    #[test]
    fn config_and_path_validation() {
        assert!(validate_config(&Config::default()).is_ok());
        let mut config = config();
        assert!(validate_config(&config).is_ok());
        config.public_url = "https://CDN.example.test:443/".into();
        assert!(validate_config(&config).is_err());
        config.public_url = "https://api.example.test".into();
        assert!(validate_config(&config).is_ok());
        config.public_cache_origin.clear();
        assert!(validate_config(&config).is_ok());
        for value in [
            "https://cache.test",
            "https://cache.test/",
            "http://localhost:9000",
            "http://127.0.0.1:9000/",
            "http://[::1]:9000",
        ] {
            assert!(origin(value).is_ok(), "{value}");
        }
        for value in [
            "http://cache.test",
            "http://localhost.evil.test",
            "ftp://cache.test",
            "https://user:secret@cache.test",
            "https://@cache.test",
            "https://cache.test?key=secret",
            "https://cache.test#x",
            "https://cache.test/a",
            "https://cache.test/a/..",
            "https://cache.test\\evil",
            " https://cache.test",
        ] {
            assert!(origin(value).is_err(), "{value}");
        }
        for path in [
            "",
            "../evil",
            "org//cache",
            "org/cache/third",
            "org/%2e%2e",
            "org/cache?x=1",
            "org/cache#x",
        ] {
            assert!(job(path, None).is_err(), "{path}");
        }
        for key in [
            "",
            "/cache/info",
            "cache/../info",
            "cache/./info",
            "cache//info",
            "cache/%2finfo",
            "cache/info?x=1",
            "cache/info#x",
            "cache\\info",
        ] {
            assert!(files_job(&[key.into()]).is_err(), "{key}");
        }
        assert!(
            files_job(&[
                "org/cache/nix-cache-info".into(),
                "org/cache/a.narinfo".into()
            ])
            .is_ok()
        );
        assert!(job("cache", Some(&["../bad".into()])).is_err());
        assert!(job("cache", Some(&vec![hash(1); MAX_HASHES + 1])).is_err());
        assert_eq!(retry_delay("3600"), Some(3_600_000));
        let later = SystemTime::now() + Duration::from_secs(3600);
        assert!(retry_delay(&httpdate::fmt_http_date(later)).unwrap() > 3_598_000);
        assert_eq!(retry_delay("nonsense"), None);
    }

    // Pacing and sweep admission are process-wide: these tests take turns.
    static SERIAL: Mutex<()> = Mutex::const_new(());

    #[tokio::test]
    async fn durable_backlog_batches_retries_and_restart() {
        let _serial = SERIAL.lock().await;
        let server = Server::new().await;
        let storage = storage();
        let state = state(storage.clone());
        let mut hashes: Vec<_> = (0..205).map(hash).collect();
        hashes.push(hash(0));
        let pending = job("org/cache", Some(&hashes)).unwrap();
        assert!(matches!(
            &pending.target,
            PurgeTarget::Narinfos { hashes, .. } if hashes.len() == 205
        ));
        let serialized = serde_json::to_value(pending.to_raw()).unwrap();
        assert_eq!(
            serialized,
            json!({"cachePath": "org/cache", "hashes": &hashes[..205]})
        );
        execute(&state, &pending, &server.endpoint).await.unwrap();
        {
            let requests = server.mock.requests.lock().await;
            assert_eq!(requests.len(), 3);
            assert_eq!(
                requests
                    .iter()
                    .map(|(_, b)| b["files"].as_array().unwrap().len())
                    .collect::<Vec<_>>(),
                [100, 100, 5]
            );
            assert_eq!(
                requests[0].1["files"][0],
                format!("https://cdn.example.test/org/cache/{}.narinfo", hash(0))
            );
            // Sends are paced 100 ms apart. Arrivals are measured here, and a
            // busy host can delay one arrival more than the next, so allow
            // half the interval: unpaced requests would arrive together.
            assert!(
                requests
                    .windows(2)
                    .all(|r| r[1].0.duration_since(r[0].0) >= Duration::from_millis(50))
            );
        }

        server.replies([]).await;
        execute(&state, &job("org/cache", None).unwrap(), &server.endpoint)
            .await
            .unwrap();
        assert_eq!(
            server.mock.requests.lock().await[0].1,
            json!({"prefixes": ["cdn.example.test/org/cache/"]})
        );

        // Scheduling must persist before dispatch. Saturate dispatch so these
        // tests never reach the production endpoint, even in the background.
        let mut permits = Vec::with_capacity(DISPATCH_LIMIT);
        while permits.len() < DISPATCH_LIMIT {
            if let Some(guard) = DispatchGuard::try_acquire() {
                permits.push(guard);
            } else {
                tokio::task::yield_now().await;
            }
        }
        schedule(&state, job("cache", Some(&[hash(1), hash(1)])).unwrap())
            .await
            .unwrap();
        schedule_cache(&state, "cache").await.unwrap();
        schedule(
            &state,
            files_job(&["cache/nix-cache-info".into(), "cache/nix-cache-info".into()]).unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(
            state
                .storage
                .list(true, "cdn-purges", None, 100)
                .await
                .unwrap()
                .len(),
            3
        );
        assert!(
            state
                .storage
                .list(false, "cdn-purges", None, 100)
                .await
                .unwrap()
                .is_empty()
        );
        drop(permits);
        server.replies([]).await;
        assert_eq!(retry_with(&state, &server.endpoint).await.unwrap(), 3);
        assert!(server.mock.requests.lock().await.iter().any(
            |(_, b)| b == &json!({"files": ["https://cdn.example.test/cache/nix-cache-info"]})
        ));

        let key = "cdn-purges/0000000000000001-legacy";
        // Exact existing TS record shape, with no new discriminant required.
        state
            .storage
            .put(
                true,
                key,
                serde_json::to_string(
                    &json!({"cachePath": "cache", "hashes": [hash(1)], "retryAt": 1}),
                )
                .unwrap()
                .as_bytes(),
            )
            .await
            .unwrap();
        server
            .replies([Reply::status(StatusCode::TOO_MANY_REQUESTS, Some("3600"))])
            .await;
        let error = retry_with(&state, &server.endpoint).await.unwrap_err();
        assert_eq!(error.message, "CDN purge request failed");
        let retained = read_job(&state, key).await;
        assert!(retained.retry_at.unwrap() >= now() + 3_598_000);
        assert_eq!(server.mock.requests.lock().await.len(), 1);
        drop(state);
        let state = self::state(storage); // New process state, same private bucket.
        assert_eq!(retry_with(&state, &server.endpoint).await.unwrap(), 0);
        assert_eq!(server.mock.requests.lock().await.len(), 1); // Not early.
        let mut ready = retained;
        ready.retry_at = Some(1);
        save(&state, key, &ready).await.unwrap();
        server
            .replies([
                Reply::status(StatusCode::TOO_MANY_REQUESTS, Some("0")),
                Reply::status(StatusCode::INTERNAL_SERVER_ERROR, Some("0")),
                Reply::status(StatusCode::OK, None),
            ])
            .await;
        assert_eq!(retry_with(&state, &server.endpoint).await.unwrap(), 1);
        assert_eq!(server.mock.requests.lock().await.len(), 3);
        assert!(state.storage.head(true, key).await.is_err());

        // A failed purge never deletes its durable record, and never keeps the
        // record behind it from being purged.
        save(&state, key, &ready).await.unwrap();
        let next = "cdn-purges/0000000000000002-next";
        save(&state, next, &ready).await.unwrap();
        server
            .replies([Reply::status(StatusCode::FORBIDDEN, None)])
            .await;
        assert!(retry_with(&state, &server.endpoint).await.is_err());
        assert_eq!(server.mock.requests.lock().await.len(), 2);
        assert!(state.storage.head(true, key).await.is_ok());
        assert!(state.storage.head(true, next).await.is_err());
        server
            .replies(vec![
                Reply::status(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("0")
                );
                3
            ])
            .await;
        assert!(retry_with(&state, &server.endpoint).await.is_err());
        assert_eq!(server.mock.requests.lock().await.len(), 3);
        assert!(read_job(&state, key).await.retry_at.unwrap() >= now().saturating_sub(100));
        server.replies([]).await;
        assert_eq!(retry_with(&state, &server.endpoint).await.unwrap(), 1);

        // A stalled response and a transport error are retried, without
        // leaking provider details into externally returned errors.
        let mut slow = Reply::status(StatusCode::OK, None);
        slow.delay = Duration::from_secs(6);
        server
            .replies([slow, Reply::status(StatusCode::OK, None)])
            .await;
        execute(&state, &ready, &server.endpoint).await.unwrap();
        assert_eq!(server.mock.requests.lock().await.len(), 2);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = format!(
            "http://{}/secret-provider-url",
            listener.local_addr().unwrap()
        );
        drop(listener);
        save(&state, key, &ready).await.unwrap();
        let error = finish(&state, key, ready, &dead).await.unwrap_err();
        assert_eq!(error.message, "CDN purge request failed");
        assert!(read_job(&state, key).await.retry_at.is_some());
        server.replies([]).await;
        let mut ready = read_job(&state, key).await;
        ready.retry_at = None;
        save(&state, key, &ready).await.unwrap();
        assert_eq!(retry_with(&state, &server.endpoint).await.unwrap(), 1);
        // The public API keeps the original management error contract. An
        // explicit closed-loopback proxy prevents any production connection.
        let mut manual = state.clone();
        manual.cdn = Some(Arc::new(dead));
        let error = purge(&manual, "cache", Some(&[hash(1)])).await.unwrap_err();
        assert_eq!(error.status, StatusCode::BAD_GATEWAY);
        assert_eq!(
            error.message,
            "the CDN refused the purge; try again shortly"
        );
        state.tasks.close();
        state.tasks.wait().await;
    }

    #[tokio::test]
    async fn failing_jobs_do_not_block_later_jobs() {
        let _serial = SERIAL.lock().await;
        let server = Server::new().await;
        let state = state(storage());
        let one = job("cache", Some(&[hash(1)])).unwrap();
        // The oldest keys: unreadable, not a valid job, and refused for good.
        let malformed = "cdn-purges/0000000000000001-malformed";
        let invalid = "cdn-purges/0000000000000002-invalid";
        let refused = "cdn-purges/0000000000000003-refused";
        let later = "cdn-purges/0000000000000004-later";
        state.storage.put(true, malformed, b"{").await.unwrap();
        state
            .storage
            .put(true, invalid, br#"{"cachePath":"../escape","hashes":[]}"#)
            .await
            .unwrap();
        save(&state, refused, &one).await.unwrap();
        save(&state, later, &one).await.unwrap();
        server
            .replies([Reply::status(StatusCode::FORBIDDEN, None)])
            .await;
        // The sweep still reports the failure, but only after the later job ran.
        assert!(retry_with(&state, &server.endpoint).await.is_err());
        assert_eq!(server.mock.requests.lock().await.len(), 2);
        assert!(state.storage.head(true, later).await.is_err());
        for kept in [malformed, invalid, refused] {
            assert!(state.storage.head(true, kept).await.is_ok(), "{kept}");
        }
        state.storage.delete(true, invalid).await.unwrap();
        state.storage.delete(true, refused).await.unwrap();

        // More stuck jobs than one listing page cannot hide the jobs after them.
        for i in 0..SWEEP_PAGE {
            let key = format!("cdn-purges/00000000000000010-stuck-{i:03}");
            state.storage.put(true, &key, b"{").await.unwrap();
        }
        let last = "cdn-purges/0000000000000002-last";
        save(&state, last, &one).await.unwrap();
        server.replies([]).await;
        assert!(retry_with(&state, &server.endpoint).await.is_err());
        assert_eq!(server.mock.requests.lock().await.len(), 1);
        assert!(state.storage.head(true, last).await.is_err());
        for key in state
            .storage
            .list(true, "cdn-purges", None, 1000)
            .await
            .unwrap()
        {
            state.storage.delete(true, &key).await.unwrap();
        }

        // A failing provider is not asked about the whole backlog: the sweep
        // stops, and each job waits out its own Retry-After.
        let keys: Vec<_> = (0..5)
            .map(|i| format!("cdn-purges/000000000000000{i}-limited"))
            .collect();
        for key in &keys {
            save(&state, key, &one).await.unwrap();
        }
        server
            .replies(vec![
                Reply::status(
                    StatusCode::TOO_MANY_REQUESTS,
                    Some("3600")
                );
                SWEEP_PROVIDER_FAILURES
            ])
            .await;
        assert!(retry_with(&state, &server.endpoint).await.is_err());
        assert_eq!(
            server.mock.requests.lock().await.len(),
            SWEEP_PROVIDER_FAILURES
        );
        server.replies([]).await;
        assert_eq!(
            retry_with(&state, &server.endpoint).await.unwrap(),
            keys.len() - SWEEP_PROVIDER_FAILURES
        );
        for (i, key) in keys.iter().enumerate() {
            assert_eq!(
                state.storage.head(true, key).await.is_ok(),
                i < SWEEP_PROVIDER_FAILURES,
                "{key}"
            );
        }
        state.tasks.close();
        state.tasks.wait().await;
    }
}
