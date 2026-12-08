//! The existing hosted management API, backed by the same PostgreSQL policy
//! rows as protocol admission. No management operation trusts proxy headers.
use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::{MatchedPath, Path, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use snowstead_cache_types::{Compiler, Protocol};
use sqlx::PgPool;

use crate::{
    AppState, auth,
    authz::{self, Action, Principal, Resource},
    cache::{
        NAME_MAX, SLUG_MAX, cache_path as path, safe_js_int as integer, valid_name, valid_org,
    },
    error::{ApiError, json_response},
    protocol_policy::CallerLimit,
    signing_management,
};

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, message)
}

fn unknown_protocol() -> ApiError {
    bad(format!(
        "Choose at least one protocol: {}",
        Protocol::names()
    ))
}
fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "Not Found")
}
fn ok(body: Value) -> Response {
    json_response(StatusCode::OK, body)
}
fn internal() -> ApiError {
    ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn cache_name(name: &str) -> Result<(), ApiError> {
    if !valid_name(name, NAME_MAX) {
        return Err(bad(
            "CacheName must be 1-64 lowercase alphanumeric chars or hyphens, no leading/trailing hyphen",
        ));
    }
    Ok(())
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn set_cache_info(tx: &mut crate::db::Transaction, path: &str) -> Result<(), ApiError> {
    let key = format!("{path}/nix-cache-info");
    sqlx::query(
        "INSERT INTO object_cleanup (is_private, key) VALUES (FALSE, $1) ON CONFLICT DO NOTHING",
    )
    .bind(key)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn set_cache_infos(
    tx: &mut crate::db::Transaction,
    slug: &str,
    names: &[String],
) -> Result<(), ApiError> {
    if names.is_empty() {
        return Ok(());
    }
    let keys: Vec<String> = names
        .iter()
        .map(|name| format!("{}/nix-cache-info", path(slug, name)))
        .collect();
    sqlx::query(
        "INSERT INTO object_cleanup (is_private, key) \
         SELECT FALSE, k FROM UNNEST($1::text[]) AS k \
         ON CONFLICT DO NOTHING",
    )
    .bind(keys)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct Org {
    id: String,
    slug: String,
    moving_from: Option<String>,
    storage_limit: Option<i64>,
    private_caches: bool,
    custom_signing_keys: bool,
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
#[cfg_attr(
    feature = "observability",
    tracing::instrument(
        target = "snowstead_observability",
        skip_all,
        name = "management.org_sql"
    )
)]
async fn org(pool: &PgPool, id: &str) -> Result<Option<Org>, ApiError> {
    Ok(sqlx::query_as!(
        Org,
        r#"
        SELECT
            id,
            slug,
            moving_from,
            storage_limit,
            private_caches,
            custom_signing_keys
        FROM orgs
        WHERE id = $1
        "#,
        id
    )
    .fetch_optional(pool)
    .await?)
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn body(request: Request) -> Result<Value, ApiError> {
    let bytes = to_bytes(request.into_body(), 1024 * 1024)
        .await
        .map_err(|_| bad("Invalid JSON in request body"))?;
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|_| bad("Invalid JSON in request body"))?;
    if !value.is_object() {
        return Err(bad("expected JSON object"));
    }
    Ok(value)
}

#[derive(Clone)]
pub(crate) struct ManagementContext {
    pub(crate) principal: Principal,
    pub(crate) org: Option<String>,
    /// The scoped org as authorization read it, so a handler which only
    /// reports it need not read it again. Absent for admin routes and for
    /// `PUT /orgs/{org}`, which may create the org.
    row: Option<Org>,
}

#[derive(Deserialize)]
struct RouteParams {
    org: Option<String>,
    cache: Option<String>,
    jti: Option<String>,
    key: Option<String>,
    pin: Option<String>,
}

#[derive(Deserialize)]
struct OrgPath {
    org: String,
}

#[derive(Deserialize)]
struct CachePath {
    cache: String,
}

pub(crate) fn router(state: AppState) -> Router<AppState> {
    let orgs = Router::new()
        .route("/overview", get(org_overview))
        .route("/move", post(move_slug))
        .route("/caches", get(list_caches).post(create_cache))
        .route("/caches/{cache}", get(get_cache))
        .merge(crate::management_auth::org_router())
        .merge(crate::management_policy::org_router())
        .merge(signing_management::org_router());
    let admin = Router::new()
        .route("/orgs", get(list_orgs))
        .route("/orgs/{org}", get(get_org).put(put_org))
        .route("/overview", get(global_overview))
        .route("/caches", get(list_caches).post(create_cache))
        .route("/caches/{cache}", get(get_cache))
        .route("/auth/sync", post(sync_auth))
        .merge(crate::management_auth::admin_router())
        .merge(crate::management_policy::admin_router());
    Router::new()
        .route("/_api/v1/orgs/{org}", get(get_org).put(put_org))
        .route("/_api/v1/orgs/{org}/", get(get_org).put(put_org))
        .nest("/_api/v1/orgs/{org}", orgs)
        .nest("/_api/v1/admin", admin)
        .route_layer(middleware::from_fn_with_state(state, authorize_and_audit))
}

/// What each management route does, for [`authz::authorize`]. Routes not
/// listed here are denied.
fn route_action(method: &Method, endpoint: &str) -> Option<Action> {
    // Axum answers HEAD with the GET handler.
    let method = if method == Method::HEAD {
        "GET"
    } else {
        method.as_str()
    };
    Some(match (method, endpoint) {
        ("GET", "" | "/" | "/overview" | "/caches" | "/caches/{cache}" | "/eviction") => {
            Action::OrgRead
        }
        (
            "GET",
            "/caches/{cache}/pins"
            | "/caches/{cache}/go"
            | "/caches/{cache}/sccache"
            | "/caches/{cache}/bazel",
        ) => Action::OrgRead,
        ("GET", "/caches/{cache}/paths") => Action::OrgRead,
        ("PUT", "" | "/") => Action::OrgSlugWrite,
        ("POST", "/move") => Action::OrgMove,
        (
            "POST",
            "/caches"
            | "/caches/{cache}/go/reset"
            | "/caches/{cache}/sccache/reset"
            | "/caches/{cache}/bazel/reset"
            | "/caches/{cache}/paths/delete"
            | "/caches/{cache}/delete"
            | "/caches/{cache}/evict"
            | "/caches/{cache}/purge",
        ) => Action::CacheWrite,
        ("POST", "/caches/{cache}/pins") | ("DELETE", "/caches/{cache}/pins/{pin}") => {
            Action::PinWrite
        }
        ("GET", "/tokens" | "/tokens/{jti}") => Action::TokenRead,
        ("POST", "/tokens" | "/tokens/{jti}/revoke") => Action::TokenWrite,
        ("GET", "/keys") => Action::ApiKeyRead,
        ("POST", "/keys") => Action::ApiKeyCreate,
        ("POST", "/keys/{key}/revoke") => Action::ApiKeyRevoke,
        ("GET", "/caches/{cache}/signing-keys") => Action::SigningKeyRead,
        (
            "POST",
            "/caches/{cache}/signing-keys" | "/caches/{cache}/signing-keys/{key}/activate",
        ) => Action::SigningKeyWrite,
        ("GET", "/audit") => Action::AuditRead,
        _ => return None,
    })
}

async fn authorize_and_audit(
    State(state): State<AppState>,
    Path(params): Path<RouteParams>,
    matched: MatchedPath,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let admin = matched.as_str().starts_with("/_api/v1/admin");
    let scope = params.org;
    if scope.as_ref().is_some_and(|id| !valid_org(id)) {
        return Err(not_found());
    }
    let endpoint = matched
        .as_str()
        .strip_prefix(if admin {
            "/_api/v1/admin"
        } else {
            "/_api/v1/orgs/{org}"
        })
        .ok_or_else(not_found)?;
    let principal = match request.extensions().get::<authz::TrustedPrincipal>() {
        Some(verified) => verified.0.clone(),
        None => auth::authenticate(request.headers(), &state).await?,
    };
    let action = if admin {
        Some(Action::Operate)
    } else {
        route_action(request.method(), endpoint)
    }
    .ok_or_else(|| ApiError::new(StatusCode::FORBIDDEN, "Forbidden"))?;
    // Only API tokens hold cache-level grants, so only they need the ID.
    let cache_id = match (&scope, &params.cache, &principal) {
        (Some(scope), Some(cache), Principal::ApiToken(_)) if !admin => {
            sqlx::query_scalar!(
                r#"
                    SELECT c.id
                    FROM caches c
                    WHERE c.org_id = $1
                        AND c.name = $2
                        AND EXISTS (
                            SELECT 1
                            FROM cache_protocols p
                            WHERE p.cache_id = c.id
                                AND p.protocol = 'nix'
                        )
                    "#,
                scope,
                Some(cache.as_str())
            )
            .fetch_optional(&state.pool)
            .await?
        }
        _ => None,
    };
    let resource = match (&scope, &params.cache) {
        (Some(org), Some(name)) if !admin => Resource::Cache {
            org,
            id: cache_id,
            name,
        },
        (Some(org), _) => Resource::Org(org),
        (None, _) => Resource::Service,
    };
    authz::authorize(&principal, action, &resource)?;
    // The operator is trusted, and so are the reads a signed-in person makes:
    // a dashboard page is several of them, and a refusal would show that
    // person an error for browsing. What they change is still counted
    // against them, as is everything an API key or token does.
    let limited = match &principal {
        Principal::Operator => false,
        Principal::WebUser(_) => !matches!(*request.method(), Method::GET | Method::HEAD),
        _ => true,
    };
    if limited {
        state
            .protocol_limits
            .check(CallerLimit::Management, &principal.actor())?;
    }
    let root_put = request.method() == Method::PUT && matches!(endpoint, "" | "/" | "/orgs/{org}");
    let row = match &scope {
        Some(scope) if !root_put => Some(
            org(&state.pool, scope)
                .await?
                .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no org {scope}")))?,
        ),
        _ => None,
    };
    let method = request.method().clone();
    let action = audit_action(&method, endpoint, admin);
    let ip = crate::app::client_ip(&state, &request);
    let old = if action == Some("org.put") {
        org(&state.pool, scope.as_deref().unwrap()).await?
    } else {
        None
    };
    // Only audited mutations need a copy, and only whitelisted fields below
    // enter the log. In particular token and key secrets are never recorded.
    let (mut request, input) = if action.is_some() && method != Method::GET {
        let (parts, stream) = request.into_parts();
        let bytes = to_bytes(stream, 1024 * 1024)
            .await
            .map_err(|_| bad("Invalid JSON in request body"))?;
        let input = serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null);
        (Request::from_parts(parts, Body::from(bytes)), input)
    } else {
        (request, Value::Null)
    };
    #[cfg(feature = "observability")]
    crate::observability::identity(&principal, scope.as_deref());
    request.extensions_mut().insert(ManagementContext {
        principal: principal.clone(),
        org: scope.clone(),
        row,
    });
    let response = next.run(request).await;
    if let Some(action) = action {
        let (parts, bytes) = response.into_parts();
        let bytes = to_bytes(bytes, 8 * 1024 * 1024)
            .await
            .map_err(|_| internal())?;
        let output: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        let mut detail = json!({});
        for field in match action {
            "token.create" => &["jti", "subject"][..],
            "key.create" => &["id", "name"],
            "cache.create" => &["private", "protocols", "retentionDays"],
            "cache.delete" => &["paths"],
            "paths.delete" => &["deleted"],
            "signing-key.stage" | "signing-key.activate" => &["id", "publicKey"],
            _ => &[],
        } {
            if let Some(v) = output.get(field) {
                detail[*field] = v.clone();
            }
        }
        if action == "key.create" || action.starts_with("signing-key.") {
            let id = detail.as_object_mut().unwrap().remove("id");
            if let Some(id) = id {
                detail["key"] = id;
            }
        }
        if action == "org.put" {
            let new = if parts.status.is_success() {
                org(&state.pool, scope.as_deref().unwrap()).await?
            } else {
                None
            };
            let terms = |o: Option<Org>| {
                o.map(|o| json!({"slug":o.slug,"storageLimit":o.storage_limit,"privateCaches":o.private_caches,"customSigningKeys":o.custom_signing_keys}))
            };
            detail = json!({"old":terms(old),"new":terms(new)});
        }
        if action == "token.revoke" {
            detail["jti"] = json!(params.jti);
        }
        if action == "key.revoke" {
            detail["key"] = json!(params.key);
        }
        if action == "pin.delete" {
            detail["name"] = json!(params.pin);
        }
        if action == "pin.create" && parts.status.is_success() {
            for field in ["name", "storePath", "keep"] {
                if let Some(value) = input.get(field) {
                    detail[field] = value.clone();
                }
            }
        }
        let cache = if endpoint.starts_with("/caches") {
            params.cache.or_else(|| {
                output
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
        } else {
            None
        };
        let actual_action = if action == "pin.create" && parts.status == StatusCode::OK {
            "pin.update"
        } else {
            action
        };
        if sqlx::query!(
            r#"
            INSERT INTO audit_logs (
                actor,
                action,
                cache_name,
                status,
                detail,
                org_id,
                ip
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
            principal.actor(),
            actual_action,
            cache,
            i32::from(parts.status.as_u16()),
            detail.to_string(),
            scope.as_deref(),
            ip
        )
        .execute(&state.pool)
        .await
        .is_err()
        {
            tracing::warn!("Recording management audit failed");
        }
        return Ok(Response::from_parts(parts, Body::from(bytes)));
    }
    Ok(response)
}

fn audit_action(method: &Method, endpoint: &str, admin: bool) -> Option<&'static str> {
    match (method.as_str(), endpoint) {
        ("PUT", "" | "/") if !admin => Some("org.put"),
        ("PUT", "/orgs/{org}") if admin => Some("org.put"),
        ("POST", "/tokens") => Some("token.create"),
        ("GET", "/tokens") if admin => Some("token.list"),
        ("POST", "/tokens/{jti}/revoke") => Some("token.revoke"),
        ("POST", "/keys") => Some("key.create"),
        ("POST", "/keys/{key}/revoke") => Some("key.revoke"),
        ("POST", "/caches") => Some("cache.create"),
        ("POST", "/caches/{cache}/signing-keys") => Some("signing-key.stage"),
        ("POST", "/caches/{cache}/signing-keys/{key}/activate") => Some("signing-key.activate"),
        ("POST", "/caches/{cache}/paths/delete") => Some("paths.delete"),
        ("POST", "/caches/{cache}/delete") => Some("cache.delete"),
        ("POST", "/caches/{cache}/purge") => Some("cache.purge"),
        ("POST", "/caches/{cache}/evict") => Some("cache.evict"),
        ("POST", "/caches/{cache}/go/reset") => Some("go.reset"),
        ("POST", "/caches/{cache}/sccache/reset") => Some("sccache.reset"),
        ("POST", "/caches/{cache}/bazel/reset") => Some("bazel.reset"),
        ("POST", "/caches/{cache}/pins") => Some("pin.create"),
        ("DELETE", "/caches/{cache}/pins/{pin}") => Some("pin.delete"),
        ("POST", "/auth/sync") => Some("auth.sync"),
        _ => None,
    }
}

async fn get_org(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Response, ApiError> {
    org_response(&state, context.org.as_deref().unwrap(), context.row, false).await
}

async fn org_overview(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
) -> Result<Response, ApiError> {
    org_response(&state, context.org.as_deref().unwrap(), context.row, true).await
}

async fn list_caches(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    request: Request,
) -> Result<Response, ApiError> {
    let url = query_url(&request)?;
    let filter = context.org.or_else(|| {
        url.query_pairs()
            .find(|(k, _)| k == "org")
            .map(|(_, v)| v.into_owned())
    });
    if filter.as_ref().is_some_and(|s| !valid_org(s)) {
        return Err(bad("org must be an org id"));
    }
    Ok(ok(
        json!({"caches":cache_summaries(&state, filter.as_deref(), None).await?}),
    ))
}

fn query_url(request: &Request) -> Result<reqwest::Url, ApiError> {
    reqwest::Url::parse(&format!("http://snowstead{}", request.uri()))
        .map_err(|_| bad("Invalid URL"))
}

async fn list_orgs(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    // hotpath's attribute captures a shared request reference in a nested
    // future; Body is Send but not Sync. Keep its async timing guard directly.
    #[cfg(feature = "profiling")]
    let _profile = hotpath::functions::build_measurement_guard_block("management.list_orgs", false);
    let url = query_url(&request)?;
    let filter = if request.uri().query().is_some() {
        let raw = request.uri().query().unwrap();
        if raw.len() + 1 > 8192 {
            return Err(ApiError::new(
                StatusCode::URI_TOO_LONG,
                "Organization filter is too long",
            ));
        }
        let pairs: Vec<_> = url.query_pairs().collect();
        if pairs.is_empty()
            || pairs.len() > 50
            || raw.split('&').any(str::is_empty)
            || pairs.iter().any(|(k, v)| k != "id" || !valid_org(v))
        {
            return Err(bad(
                "Use 1 to 50 id parameters, each containing 1 to 128 letters, numbers, underscores, or dashes",
            ));
        }
        Some(
            pairs
                .into_iter()
                .map(|(_, v)| v.into_owned())
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };
    let rows = sqlx::query_as!(
        Org,
        r#"
        SELECT
            id,
            slug,
            moving_from,
            storage_limit,
            private_caches,
            custom_signing_keys
        FROM orgs
        WHERE ($1::text[] IS NULL OR id = ANY($1))
        ORDER BY id
        "#,
        filter.as_deref()
    )
    .fetch_all(&state.pool)
    .await?;
    Ok(ok(json!({"orgs":rows})))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn global_overview(State(state): State<AppState>) -> Result<Response, ApiError> {
    let text = crate::profile_future!(
        sqlx::query_scalar!(
            r#"
        SELECT JSON_BUILD_OBJECT(
            'orgs', (
                SELECT COUNT(*)
                FROM orgs
            ),
            'caches', (
                SELECT COUNT(*)
                FROM caches
            ),
            'paths', (
                SELECT COALESCE((SELECT SUM(path_count) FROM caches), 0)
                    + COALESCE((SELECT SUM(path_delta) FROM nix_cache_usage_deltas), 0)
            ),
            'storedBytes', (
                SELECT COALESCE((SELECT SUM(size) FROM caches), 0)
                    + COALESCE((SELECT SUM(size_delta) FROM nix_cache_usage_deltas), 0)
            ),
            'physicalStoredBytes', (
                SELECT COALESCE(SUM(file_size), 0)
                FROM blob_objects
            ),
            'pendingBytes', (
                SELECT COALESCE(SUM(file_size), 0)
                FROM upload_sessions
                WHERE status = 'finalizing'
                    OR (status IN ('pending', 'uploading', 'streaming') AND expires_at > NOW())
            ),
            'uploadsPending', (
                SELECT COUNT(*)
                FROM upload_sessions
                WHERE status = 'finalizing'
                    OR (status IN ('pending', 'uploading', 'streaming') AND expires_at > NOW())
            ),
            'servedThisMonth', (
                SELECT COALESCE(SUM(bytes), 0)
                FROM bandwidth_daily
                WHERE day >= DATE_TRUNC('month', NOW() AT TIME ZONE 'UTC')::date
            ),
            'publicServedThisMonth', (
                SELECT COALESCE(SUM(public_bytes), 0)
                FROM bandwidth_daily
                WHERE day >= DATE_TRUNC('month', NOW() AT TIME ZONE 'UTC')::date
            ),
            'activeTokens', (
                SELECT COUNT(*)
                FROM api_tokens
                WHERE revoked_at IS NULL
                    AND (expires_at IS NULL OR expires_at > NOW())
            ),
            'apiKeys', (
                SELECT COUNT(*)
                FROM org_api_keys
                WHERE revoked_at IS NULL
            )
        )::text AS "overview!"
        "#
        )
        // Reporting totals may lag; authorization and mutations use primary.
        .fetch_one(state.read_pool()),
        label = "management.global_overview_sql"
    )
    .await?;
    Ok(ok(serde_json::from_str(&text).map_err(|_| internal())?))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn bandwidth(
    pool: &PgPool,
    scope: Option<&str>,
    cache: Option<i32>,
) -> Result<Value, ApiError> {
    let rows = crate::profile_future!(
        sqlx::query!(
            r#"
        SELECT
            product,
            COALESCE(SUM(bytes), 0)::bigint AS "bytes!",
            COALESCE(SUM(public_bytes), 0)::bigint AS "public_bytes!"
        FROM bandwidth_daily
        WHERE day >= DATE_TRUNC('month', NOW() AT TIME ZONE 'UTC')::date
            AND ($1::text IS NULL OR org_id = $1)
            AND ($2::int IS NULL OR cache_id = $2)
        GROUP BY product
        "#,
            scope,
            cache
        )
        .fetch_all(pool),
        label = "management.bandwidth_sql"
    )
    .await?;
    let mut result =
        json!({"servedThisMonth":0,"publicServedThisMonth":0,"servedThisMonthByProduct":{}});
    for protocol in Protocol::ALL.into_iter().filter(|p| p.tracks_entries()) {
        result["servedThisMonthByProduct"][protocol.as_str()] = json!(0);
    }
    let mut served = 0;
    let mut public = 0;
    for row in rows {
        served += row.bytes;
        public += row.public_bytes;
        result["servedThisMonthByProduct"][row.product] = json!(row.bytes + row.public_bytes);
    }
    result["servedThisMonth"] = json!(served);
    result["publicServedThisMonth"] = json!(public);
    Ok(result)
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
#[cfg_attr(
    feature = "observability",
    tracing::instrument(
        target = "snowstead_observability",
        skip_all,
        name = "management.org_response"
    )
)]
async fn org_response(
    state: &AppState,
    id: &str,
    row: Option<Org>,
    include_caches: bool,
) -> Result<Response, ApiError> {
    let row = match row {
        Some(row) => row,
        None => org(&state.pool, id)
            .await?
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no org {id}")))?,
    };
    let mut result = serde_json::to_value(row).map_err(|_| internal())?;
    // Independent read-only reports: one round trip of latency, not one each.
    // The bandwidth import time rides along with usage as a scalar subquery.
    let usage = crate::profile_future!(
        sqlx::query!(
            r#"
        SELECT
            COALESCE(SUM(used), 0)::bigint AS "used!",
            COALESCE(SUM(pending), 0)::bigint AS "pending!",
            (
                SELECT MAX(imported_at)
                FROM bandwidth_daily
            ) AS "updated?"
        FROM (
            SELECT
                SUM(size) AS used,
                0 AS pending
            FROM caches
            WHERE org_id = $1
            UNION ALL
            SELECT
                SUM(d.size_delta),
                0
            FROM nix_cache_usage_deltas d
            JOIN caches c ON c.id = d.cache_id
            WHERE c.org_id = $1
            UNION ALL
            SELECT
                0,
                SUM(u.file_size)
            FROM upload_sessions u
            JOIN caches c ON c.id = u.cache_id
            WHERE c.org_id = $1
                AND (u.status = 'finalizing'
                    OR (u.status IN ('pending', 'uploading', 'streaming') AND u.expires_at > NOW()))
            UNION ALL
            SELECT
                SUM(e.size) FILTER (WHERE e.uploaded_at IS NOT NULL),
                SUM(e.size) FILTER (WHERE e.uploaded_at IS NULL)
            FROM go_entries e
            JOIN caches c ON c.id = e.cache_id
            WHERE c.org_id = $1
                AND e.generation = c.go_generation
                AND e.expires_at > NOW()
            UNION ALL
            SELECT
                SUM(e.size) FILTER (WHERE e.uploaded_at IS NOT NULL),
                SUM(e.size) FILTER (WHERE e.uploaded_at IS NULL)
            FROM sccache_entries e
            JOIN caches c ON c.id = e.cache_id
            WHERE c.org_id = $1
                AND e.generation = c.sccache_generation
                AND e.expires_at > NOW()
            UNION ALL
            SELECT SUM(u.size), 0
            FROM bazel_usage u
            JOIN bazel_caches b ON b.cache_id=u.cache_id AND b.generation=u.generation
            JOIN caches c ON c.id=b.cache_id
            WHERE c.org_id=$1
        ) usage
        "#,
            id
        )
        .fetch_one(state.read_pool()),
        label = "management.org_usage_sql"
    );
    let caches = async {
        Ok(if include_caches {
            Some(cache_summaries(state, Some(id), None).await?)
        } else {
            None
        })
    };
    let (usage, served, caches) = tokio::try_join!(
        async { usage.await.map_err(ApiError::from) },
        bandwidth(state.read_pool(), Some(id), None),
        caches,
    )?;
    result["used"] = json!(usage.used);
    result["pending"] = json!(usage.pending);
    result
        .as_object_mut()
        .unwrap()
        .extend(served.as_object().unwrap().clone());
    let updated: Option<DateTime<Utc>> = usage.updated;
    result["bandwidthUpdatedAt"] =
        json!(updated.map(|at| at.to_rfc3339_opts(SecondsFormat::Millis, true)));
    if let Some(caches) = caches {
        result["caches"] = json!(caches);
    }
    Ok(ok(result))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
#[cfg_attr(
    feature = "observability",
    tracing::instrument(
        target = "snowstead_observability",
        skip_all,
        name = "management.cache_summaries"
    )
)]
async fn cache_summaries(
    state: &AppState,
    scope: Option<&str>,
    name: Option<&str>,
) -> Result<Vec<Value>, ApiError> {
    // Aggregate bandwidth separately from published paths so neither relation
    // multiplies the other's counts. Compute it once, even when stale cache
    // statistics underestimate the selected inventory as a single row.
    let rows = crate::profile_future!(sqlx::query_scalar!(
        r#"
        WITH monthly AS MATERIALIZED (
            SELECT
                b.cache_id,
                SUM(b.bytes)::bigint AS origin,
                SUM(b.public_bytes)::bigint AS public,
                COALESCE(SUM(b.bytes + b.public_bytes) FILTER (WHERE b.product = 'nix'), 0)::bigint AS nix,
                COALESCE(SUM(b.bytes + b.public_bytes) FILTER (WHERE b.product = 'go'), 0)::bigint AS go,
                COALESCE(SUM(b.bytes + b.public_bytes) FILTER (WHERE b.product = 'sccache'), 0)::bigint AS sccache
            FROM bandwidth_daily b
            WHERE b.day >= DATE_TRUNC('month', NOW() AT TIME ZONE 'UTC')::date
                AND b.cache_id = ANY(ARRAY(
                    SELECT c.id
                    FROM caches c
                    WHERE ($1::text IS NULL OR c.org_id = $1)
                        AND ($2::text IS NULL OR c.name = $2)
                ))
            GROUP BY b.cache_id
        ), pinned AS MATERIALIZED (
            SELECT
                e.cache_id,
                COALESCE(SUM(b.file_size), 0)::bigint AS bytes
            FROM (
                SELECT DISTINCT
                    m.cache_id,
                    m.store_path_hash
                FROM pin_paths m
                JOIN pin_revisions r ON r.id = m.revision_id
                JOIN pins p ON p.id = r.pin_id
                WHERE m.cache_id = ANY(ARRAY(
                    SELECT c.id
                    FROM caches c
                    WHERE ($1::text IS NULL OR c.org_id = $1)
                        AND ($2::text IS NULL OR c.name = $2)
                ))
                    AND (
                        r.revision = p.current_revision
                        OR p.keep_kind = 'forever'
                        OR (p.keep_kind = 'revisions' AND r.revision > p.current_revision - p.keep_value)
                        OR (p.keep_kind = 'days' AND r.superseded_at > NOW() - p.keep_value * INTERVAL '1 day')
                    )
            ) kept
            JOIN published_paths e ON e.cache_id = kept.cache_id
                AND e.store_path_hash = kept.store_path_hash
            JOIN blob_objects b ON b.id = e.blob_object_id
            GROUP BY e.cache_id
        ), deltas AS (
            SELECT
                cache_id,
                SUM(path_delta)::bigint AS path_delta,
                SUM(size_delta)::bigint AS size_delta
            FROM nix_cache_usage_deltas
            GROUP BY cache_id
        ), summaries AS (
            SELECT
                c.id,
                c.name,
                JSONB_BUILD_OBJECT(
                    'name', c.name,
                    'path', CASE WHEN o.slug = 'default' THEN c.name ELSE o.slug || '/' || c.name END,
                    'private', NOT c.is_public,
                    'org', c.org_id,
                    'protocols', ARRAY(
                        SELECT protocol
                        FROM cache_protocols
                        WHERE cache_id = c.id
                        ORDER BY protocol DESC
                    ),
                    'retentionDays', c.retention_days,
                    'createdAt', TO_CHAR(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
                    'paths', c.path_count + COALESCE(d.path_delta, 0),
                    'size', c.size + COALESCE(d.size_delta, 0),
                    'addedLastWeek', COUNT(p.id) FILTER (WHERE p.created_at >= NOW() - INTERVAL '7 days'),
                    'lastAddedAt', TO_CHAR(MAX(p.created_at) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
                ) AS summary
            FROM caches c
            JOIN orgs o ON o.id = c.org_id
            LEFT JOIN deltas d ON d.cache_id = c.id
            LEFT JOIN published_paths p ON p.cache_id = c.id
            WHERE ($1::text IS NULL OR c.org_id = $1)
                AND ($2::text IS NULL OR c.name = $2)
            GROUP BY c.id, o.slug, d.path_delta, d.size_delta
        )
        SELECT (s.summary || JSONB_BUILD_OBJECT(
            'pinnedSize', COALESCE(pin.bytes, 0),
            'servedThisMonth', COALESCE(m.origin, 0),
            'publicServedThisMonth', COALESCE(m.public, 0),
            'servedThisMonthByProduct', JSONB_BUILD_OBJECT(
                'nix', COALESCE(m.nix, 0),
                'go', COALESCE(m.go, 0),
                'sccache', COALESCE(m.sccache, 0)
            )
        ))::text AS "summary!"
        FROM summaries s
        LEFT JOIN monthly m ON m.cache_id = s.id
        LEFT JOIN pinned pin ON pin.cache_id = s.id
        ORDER BY s.name
        "#,
        scope,
        name
    ).fetch_all(state.read_pool()), label = "management.cache_summaries_sql").await?;
    rows.iter()
        .map(|text| serde_json::from_str(text).map_err(|_| internal()))
        .collect()
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn get_cache(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(params): Path<CachePath>,
) -> Result<Response, ApiError> {
    let state = &state;
    let scope = context.org.as_deref().unwrap_or("default");
    let name = params.cache.as_str();
    cache_name(name)?;
    let mut result = cache_summaries(state, Some(scope), Some(name))
        .await?
        .pop()
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no cache named {name}")))?;
    let cache = sqlx::query!(
        r#"
        SELECT
            id,
            signing_public_key
        FROM caches
        WHERE org_id = $1
            AND name = $2
        "#,
        scope,
        name
    )
    .fetch_optional(&state.pool)
    .await?
    .ok_or_else(not_found)?;
    result["publicKey"] = json!(match cache.signing_public_key {
        Some(key) => Some(key),
        None => signing_management::shared_public_key(&state.config)?,
    });
    let rows = sqlx::query_scalar!(
        r#"
        SELECT JSON_BUILD_OBJECT(
            'storePath', p.store_path,
            'size', b.file_size,
            'addedAt', TO_CHAR(p.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
        )::text AS "path!"
        FROM published_paths p
        JOIN blob_objects b ON b.id = p.blob_object_id
        WHERE p.cache_id = $1
        ORDER BY p.created_at DESC, p.id DESC
        LIMIT 10
        "#,
        cache.id
    )
    .fetch_all(state.read_pool())
    .await?;
    result["recentPaths"] = Value::Array(
        rows.iter()
            .map(|s| serde_json::from_str(s).map_err(|_| internal()))
            .collect::<Result<_, _>>()?,
    );
    Ok(ok(result))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn put_org(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    Path(params): Path<OrgPath>,
    request: Request,
) -> Result<Response, ApiError> {
    let state = &state;
    let id = params.org.as_str();
    let raw = body(request).await?;
    // Only the operator sets limits; a slug change is authorized by the route.
    let limits = |principal: &Principal| {
        authz::authorize(principal, Action::OrgLimitsWrite, &Resource::Org(id))
    };
    if [
        "storageLimit",
        "privateCaches",
        "customSigningKeys",
        "limitsVersion",
    ]
    .iter()
    .any(|field| raw.get(*field).is_some())
    {
        limits(&context.principal)?;
    }
    if raw.as_object().unwrap().keys().any(|k| {
        ![
            "slug",
            "storageLimit",
            "privateCaches",
            "customSigningKeys",
            "limitsVersion",
        ]
        .contains(&k.as_str())
    }) {
        return Err(bad("Invalid organization settings"));
    }
    // Decimal strings preserve the full Postgres bigint range in JSON clients.
    let version = raw
        .get("limitsVersion")
        .map(|value| {
            value
                .as_str()
                .and_then(|v| v.parse::<i64>().ok())
                .filter(|v| *v > 0)
                .ok_or_else(|| bad("limitsVersion must be a positive bigint string"))
        })
        .transpose()?;
    if version.is_some()
        && ["storageLimit", "privateCaches", "customSigningKeys"]
            .iter()
            .any(|field| raw.get(*field).is_none())
    {
        return Err(bad("limitsVersion requires the complete limits policy"));
    }
    for field in ["privateCaches", "customSigningKeys"] {
        if raw.get(field).is_some_and(|v| !v.is_boolean()) {
            return Err(bad(format!("{field} must be a boolean")));
        }
    }
    if raw
        .get("storageLimit")
        .is_some_and(|v| !v.is_null() && !integer(v).is_some_and(|n| n >= 0))
    {
        return Err(bad(
            "storageLimit must be a non-negative safe integer or null",
        ));
    }
    let mut tx = crate::profile_future!(
        crate::db::begin(state),
        label = "management.put_org_pool_begin"
    )
    .await?;
    // Slug uniqueness across both `slug` and `moving_from` is enforced lock-free
    // by `org_slug_claims` (unique primary key maintained by trigger on `orgs`).
    let current: Option<(String, Option<String>, Option<i64>)> =
        sqlx::query_as("SELECT slug, moving_from, limits_version FROM orgs WHERE id = $1")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(stored) = current.as_ref().and_then(|o| o.2) {
        if version.is_some_and(|incoming| incoming <= stored) {
            tx.commit().await?;
            return org_response(state, id, None, false).await;
        }
        if version.is_none()
            && ["storageLimit", "privateCaches", "customSigningKeys"]
                .iter()
                .any(|field| raw.get(*field).is_some())
        {
            return Err(bad("limitsVersion is required for this organization"));
        }
    }
    // Creating an org sets its limits.
    if current.is_none() {
        limits(&context.principal)?;
    }
    let mut slug = current.as_ref().map(|o| o.0.clone());
    if let Some(wanted) = raw.get("slug")
        && Some(wanted) != slug.as_ref().map(|s| json!(s)).as_ref()
    {
        if id == "default" {
            return Err(bad("the default org's slug can't change"));
        }
        let wanted=wanted.as_str().filter(|s|valid_name(s,SLUG_MAX)).ok_or_else(||bad("slug must be 1 to 39 lowercase letters, digits, or dashes, not starting or ending with a dash"))?;
        if crate::cache_host::reserved_name(&state.config, wanted) {
            return Err(bad(format!("{wanted} is reserved")));
        }
        let holder = sqlx::query_scalar!(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM orgs
                WHERE id <> $1
                    AND (slug = $2 OR moving_from = $2)
            ) AS "exists!"
            "#,
            id,
            wanted
        )
        .fetch_one(&mut *tx)
        .await?;
        if holder {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("{wanted} is taken"),
            ));
        }
        if current.as_ref().is_some_and(|o| o.1.is_some()) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "the last slug change is still moving the org's caches; finish it with POST /move first",
            ));
        }
        slug = Some(wanted.into());
    }
    let slug = slug.ok_or_else(|| bad("slug is needed to create an org"))?;
    let mut moving = current.as_ref().and_then(|o| o.1.clone());
    if current.as_ref().is_some_and(|old| old.0 != slug) {
        let has_caches: bool = sqlx::query_scalar!(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM caches
                WHERE org_id = $1
            ) AS "exists!"
            "#,
            id
        )
        .fetch_one(&mut *tx)
        .await?;
        if has_caches {
            moving = current.as_ref().map(|o| o.0.clone());
        }
        let names = sqlx::query_scalar!(
            r#"
            SELECT c.name
            FROM caches c
            WHERE c.org_id = $1
                AND c.is_public
                AND EXISTS (
                    SELECT 1
                    FROM cache_protocols p
                    WHERE p.cache_id = c.id
                        AND p.protocol = 'nix'
                )
            "#,
            id
        )
        .fetch_all(&mut *tx)
        .await?;
        set_cache_infos(&mut tx, &slug, &names).await?;
    }
    if let Err(err) = sqlx::query!(
        r#"
        INSERT INTO orgs (
            id,
            slug,
            moving_from,
            storage_limit,
            private_caches,
            custom_signing_keys
        )
        VALUES ($1, $2, $3, $4, COALESCE($6, TRUE), COALESCE($7, FALSE))
        ON CONFLICT (id) DO UPDATE
        SET slug = $2,
            moving_from = $3,
            storage_limit = CASE WHEN $5 THEN $4 ELSE orgs.storage_limit END,
            private_caches = COALESCE($6, orgs.private_caches),
            custom_signing_keys = COALESCE($7, orgs.custom_signing_keys)
        "#,
        id,
        &slug,
        moving,
        raw.get("storageLimit").and_then(integer),
        raw.get("storageLimit").is_some(),
        raw.get("privateCaches").and_then(Value::as_bool),
        raw.get("customSigningKeys").and_then(Value::as_bool)
    )
    .execute(&mut *tx)
    .await
    {
        if err
            .as_database_error()
            .is_some_and(|db_err| db_err.code().as_deref() == Some("23505"))
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                format!("{slug} is taken"),
            ));
        }
        return Err(err.into());
    }
    if let Some(version) = version {
        // A new org has no row to lock above, so two registrations can both
        // reach this write. The older one loses here, along with its policy.
        let advanced = sqlx::query(
            "UPDATE orgs SET limits_version = $2 WHERE id = $1 \
             AND (limits_version IS NULL OR limits_version < $2)",
        )
        .bind(id)
        .bind(version)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if advanced != 1 {
            tx.rollback().await?;
            return org_response(state, id, None, false).await;
        }
    }
    tx.commit().await?;
    if raw.get("storageLimit").is_some() {
        state.bazel.retarget();
    }
    // Report the row this request just wrote, not the one read before it.
    org_response(state, id, None, false).await
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn create_cache(
    State(state): State<AppState>,
    Extension(context): Extension<ManagementContext>,
    request: Request,
) -> Result<Response, ApiError> {
    let state = &state;
    let scope = context.org.as_deref();
    let raw = body(request).await?;
    let name = raw.get("name").and_then(Value::as_str).unwrap_or("");
    cache_name(name)?;
    if ["nar", "private", "nix-cache-info"].contains(&name) {
        return Err(bad(format!("{name} is reserved")));
    }
    let requested_org = match raw.get("org") {
        None => "default",
        Some(value) => value
            .as_str()
            .filter(|id| valid_org(id))
            .ok_or_else(|| bad("org must be an org id"))?,
    };
    let id = scope.unwrap_or(requested_org);
    let private = raw
        .get("private")
        .map(|v| v.as_bool().ok_or_else(|| bad("private must be a boolean")))
        .transpose()?;
    let retention = raw.get("retentionDays");
    if retention
        .is_some_and(|v| !v.is_null() && !integer(v).is_some_and(|n| (1..=3650).contains(&n)))
    {
        return Err(bad(
            "retentionDays must be a whole number of days from 1 to 3650, or null",
        ));
    }
    let requested = if let Some(p) = raw.get("protocols") {
        let p = p
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(unknown_protocol)?;
        let mut result = Vec::new();
        for value in p {
            let protocol = value
                .as_str()
                .and_then(Protocol::parse)
                .ok_or_else(unknown_protocol)?;
            if result.contains(&protocol) {
                return Err(bad("protocols must not contain duplicates"));
            }
            result.push(protocol);
        }
        Some(result)
    } else {
        None
    };
    let mut tx = crate::profile_future!(
        crate::db::begin(state),
        label = "management.create_cache_pool_begin"
    )
    .await?;
    let row: Option<(
        String,
        bool,
        Option<i64>,
        Option<i32>,
        Option<bool>,
        Vec<String>,
    )> = sqlx::query_as(
        "SELECT o.slug, o.private_caches, o.storage_limit, c.id, c.is_public, \
         COALESCE(ARRAY(SELECT p.protocol FROM cache_protocols p WHERE p.cache_id = c.id ORDER BY p.protocol DESC), '{}'::text[]) \
         FROM orgs o \
         LEFT JOIN caches c ON c.org_id = o.id AND c.name = $2 \
         WHERE o.id = $1",
    )
    .bind(id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    let (slug, allowed, storage_limit, existing_id, existing_public, raw_protocols) =
        row.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, format!("no org {id}")))?;
    let existing = existing_id.zip(existing_public);
    let old_protocols: Vec<Protocol> = raw_protocols
        .iter()
        .map(|p| Protocol::parse(p).expect("cache_protocols admits only known protocols"))
        .collect();
    let protocols = requested
        .or_else(|| existing.as_ref().map(|_| old_protocols.clone()))
        .ok_or_else(unknown_protocol)?;
    if old_protocols.iter().any(|p| !protocols.contains(p)) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "Enabled protocols cannot be removed",
        ));
    }
    if existing.is_none()
        && state.config.require_cache_signing_keys
        && state.config.signing_master_key.is_empty()
    {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "cache signing requires SIGNING_MASTER_KEY",
        ));
    }
    if private == Some(true) && !allowed && existing.as_ref().is_none_or(|c| c.1) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this org does not allow private caches: its private caches keep serving their paths, but take no pushes, and no new ones can be made",
        ));
    }
    let changing = existing.as_ref().is_some_and(|c| private == Some(c.1));
    if changing {
        let cache = existing.as_ref().unwrap().0;
        let present = sqlx::query!(
            r#"
            SELECT
                EXISTS (
                    SELECT 1
                    FROM published_paths
                    WHERE cache_id = $1
                ) AS "paths!",
                EXISTS (
                    SELECT 1
                    FROM go_entries e
                    JOIN caches c ON c.id = e.cache_id
                    WHERE c.id = $1
                        AND e.generation = c.go_generation
                        AND e.expires_at > NOW()
                ) AS "go!",
                EXISTS (
                    SELECT 1
                    FROM sccache_entries e
                    JOIN caches c ON c.id = e.cache_id
                    WHERE c.id = $1
                        AND e.generation = c.sccache_generation
                        AND e.expires_at > NOW()
                ) AS "sccache!"
            "#,
            cache
        )
        .fetch_one(&mut *tx)
        .await?;
        if present.paths {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "only a cache without published paths can change visibility",
            ));
        }
        for compiler in Compiler::ALL {
            let present = match compiler {
                Compiler::Go => present.go,
                Compiler::Sccache => present.sccache,
            };
            let label = compiler.protocol().label();
            if present {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    format!(
                        "only a cache without {label} entries or uploads can change visibility; reset {label} data first"
                    ),
                ));
            }
        }
    }
    let created = existing.is_none();
    let cache: i32 = if let Some((cache_id, _)) = &existing {
        *cache_id
    } else {
        sqlx::query_scalar!(
            r#"
            INSERT INTO caches (
                name,
                org_id,
                is_public
            )
            VALUES ($1, $2, $3)
            ON CONFLICT (org_id, name) DO NOTHING
            RETURNING id
            "#,
            name,
            id,
            private != Some(true)
        )
        .fetch_optional(&mut *tx)
        .await?
        // Another request created this name after the read above. Its row
        // was not there to lock, so let the caller retry against it.
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Cache is being created; retry",
            )
            .header(
                axum::http::header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("1"),
            )
        })?
    };
    if created && let Some(key) = signing_management::new_cache_key(&state.config, cache).await? {
        sqlx::query!(
            r#"
            UPDATE caches
            SET signing_key_name = $2,
                signing_public_key = $3,
                signing_key_sealed = $4
            WHERE id = $1
            "#,
            cache,
            &key.signing_key_name,
            &key.signing_public_key,
            &key.signing_key_sealed
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query!(
            r#"
            INSERT INTO cache_signing_keys (
                id,
                cache_id,
                signing_key_name,
                signing_public_key,
                signing_key_sealed,
                managed_public_key,
                state
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'active')
            "#,
            key.id,
            cache,
            key.signing_key_name,
            key.signing_public_key,
            key.signing_key_sealed,
            key.managed_public_key
        )
        .execute(&mut *tx)
        .await?;
    }
    if protocols.contains(&Protocol::Bazel)
        && (!old_protocols.contains(&Protocol::Bazel) || raw.get("bazelCapacity").is_some())
    {
        let allocation = match raw.get("bazelCapacity") {
            Some(value) => integer(value)
                .filter(|size| *size >= 0)
                .ok_or_else(|| bad("bazelCapacity must be a nonnegative byte count"))?,
            None => storage_limit
                .unwrap_or(1024 * 1024 * 1024)
                .min(1024 * 1024 * 1024),
        };
        sqlx::query("INSERT INTO bazel_caches(cache_id, generation, capacity) VALUES ($1,$2,$3) ON CONFLICT(cache_id) DO UPDATE SET capacity=EXCLUDED.capacity")
            .bind(cache)
            .bind(uuid::Uuid::now_v7().to_string())
            .bind(allocation)
            .execute(&mut *tx)
            .await?;
    }
    if changing {
        // Visibility changes cannot expose objects from a private generation.
        // In-flight writers may finish only in the retired generation.
        sqlx::query("UPDATE bazel_caches SET generation=$2 WHERE cache_id=$1")
            .bind(cache)
            .bind(uuid::Uuid::now_v7().to_string())
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query!(
        r#"
        INSERT INTO cache_protocols (
            cache_id,
            protocol
        )
        SELECT
            $1,
            UNNEST($2::text[])
        ON CONFLICT DO NOTHING
        "#,
        cache,
        &protocols
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect::<Vec<_>>()
    )
    .execute(&mut *tx)
    .await?;
    let updated: Option<(bool, Option<i32>, DateTime<Utc>)> = sqlx::query_as(
        "UPDATE caches \
         SET is_public = COALESCE($2, is_public), \
             retention_days = CASE WHEN $3 THEN $4 ELSE retention_days END \
         WHERE id = $1 \
             AND ($2 IS NULL OR is_public = $2 OR NOT EXISTS (SELECT 1 FROM published_paths WHERE cache_id = id)) \
         RETURNING is_public, retention_days, created_at",
    )
    .bind(cache)
    .bind(private.map(|p| !p))
    .bind(retention.is_some())
    .bind(retention.and_then(integer).map(|n| n as i32))
    .fetch_optional(&mut *tx)
    .await?;
    let (public, days, at) = updated.ok_or_else(|| {
        ApiError::new(
            StatusCode::CONFLICT,
            "only a cache without published paths can change visibility",
        )
    })?;
    set_cache_info(&mut tx, &path(&slug, name)).await?;
    tx.commit().await?;
    if protocols.contains(&Protocol::Bazel) {
        // A new Bazel cache divides its organization's remaining storage
        // further, and a capacity may have been lowered.
        state.bazel.retarget();
    }
    Ok(json_response(
        if created {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        json!({"name":name,"path":path(&slug,name),"private":!public,"protocols":protocols,"retentionDays":days,"createdAt":at.to_rfc3339_opts(SecondsFormat::Millis,true),"created":created,"changed":changing||(!created&&protocols.iter().any(|p|!old_protocols.contains(p)))}),
    ))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn sync_auth(State(state): State<AppState>) -> Result<Response, ApiError> {
    // Authentication reads SQL directly; no KV replica needs synchronization.
    let counts = sqlx::query!(
        r#"
        SELECT
            COUNT(*) AS "caches!",
            COUNT(*) FILTER (WHERE NOT is_public) AS "private!"
        FROM caches
        "#
    )
    .fetch_one(&state.pool)
    .await?;
    let revoked = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*) AS "count!"
        FROM api_tokens
        WHERE revoked_at IS NOT NULL
            AND (expires_at IS NULL OR expires_at > NOW())
        "#
    )
    .fetch_one(&state.pool)
    .await?;
    Ok(ok(
        json!({"caches":counts.caches,"private":counts.private,"revocations":revoked}),
    ))
}

#[cfg_attr(feature = "profiling", hotpath::measure)]
async fn move_slug(
    State(state): State<AppState>,
    Path(params): Path<OrgPath>,
    request: Request,
) -> Result<Response, ApiError> {
    let state = &state;
    let id = params.org.as_str();
    let input = body(request).await?;
    let at = input.get("cursor").filter(|v| !v.is_null());
    at.map(|v| {
        v.get("phase")
            .and_then(Value::as_str)
            .filter(|s| ["public", "private"].contains(s))
            .ok_or_else(|| bad("cursor must be a previous answer's next"))
    })
    .transpose()?;
    let cursor = at.and_then(|v| v.get("cursor"));
    cursor
        .map(|v| {
            v.as_str()
                .ok_or_else(|| bad("cursor must be a previous answer's next"))
        })
        .transpose()?;
    let mut tx = crate::profile_future!(
        crate::db::begin(state),
        label = "management.move_slug_pool_begin"
    )
    .await?;
    let moving: Option<String> = sqlx::query_scalar("SELECT moving_from FROM orgs WHERE id = $1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    let Some(from) = moving else {
        return Ok(ok(json!({"done":true})));
    };
    // Reads already resolve the new slug from SQL, and narinfo is rendered
    // from it. Only the old slug's cache-info objects remain to retire.
    let names = sqlx::query_scalar!(
        r#"
            SELECT name
            FROM caches
            WHERE org_id = $1
            "#,
        id
    )
    .fetch_all(&mut *tx)
    .await?;
    set_cache_infos(&mut tx, &from, &names).await?;
    sqlx::query("UPDATE orgs SET moving_from = NULL WHERE id = $1 AND moving_from = $2")
        .bind(id)
        .bind(&from)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ok(json!({"done":true})))
}
