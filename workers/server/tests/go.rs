mod common;

use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    http::{HeaderMap, Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::StreamExt;
use hmac::{Hmac, KeyInit, Mac};
use object_store::{ObjectStoreExt, memory::InMemory};
use serde_json::json;
use sha2::{Digest, Sha256};
use snowstead_server::{AppState, capacity::evict, config::Config, router, storage::Storage};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::sync::Arc;
use tower::ServiceExt;

fn jwt(org: &str, cache: &str, perms: &[&str]) -> String {
    let claims = json!({"jti":format!("compiler-{org}-{cache}-{}", perms.join("+")),"sub":"compiler","iss":"snowstead","aud":"snowstead","iat":1,"org":org,"caches":[cache],"perms":perms});
    let input = format!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap())
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(b"fixture-jwt").unwrap();
    mac.update(input.as_bytes());
    format!(
        "{input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}
async fn fixture(pool: &PgPool) -> AppState {
    fixture_with_storage(pool, common::storage()).await
}

async fn fixture_with_storage(pool: &PgPool, storage: Storage) -> AppState {
    sqlx::raw_sql("INSERT INTO orgs(id,slug) VALUES ('org_a','alpha'),('org_b','beta');
        INSERT INTO caches(name,org_id,is_public) VALUES ('compiler','org_a',false),('compiler','org_b',false),('public','org_a',true);
        INSERT INTO cache_protocols(cache_id,protocol) SELECT id,kind FROM caches CROSS JOIN (VALUES ('go'),('sccache'),('nix')) p(kind);")
        .execute(pool).await.unwrap();
    AppState::new(pool.clone(), config(), storage, reqwest::Client::new()).unwrap()
}

fn config() -> Config {
    Config {
        jwt_secret: "fixture-jwt".into(),
        shared_auth_token: Some("legacy".into()),
        ..Default::default()
    }
}
fn path(cache: &str, digit: char) -> String {
    format!(
        "/_api/v1/go/alpha/{cache}/v1/actions/{}",
        digit.to_string().repeat(64)
    )
}
async fn send(
    app: &Router,
    method: &str,
    path: &str,
    credential: Option<&str>,
    headers: &[(&str, &str)],
    bytes: &[u8],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(token) = credential {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    for (key, value) in headers {
        req = req.header(*key, *value);
    }
    let response = app
        .clone()
        .oneshot(req.body(Body::from(bytes.to_vec())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    (
        status,
        headers,
        to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
}
async fn put(app: &Router, path: &str, token: &str, bytes: &[u8]) -> StatusCode {
    send(
        app,
        "PUT",
        path,
        Some(token),
        &[
            ("content-length", &bytes.len().to_string()),
            ("x-snowstead-output-id", &hex::encode(Sha256::digest(bytes))),
        ],
        bytes,
    )
    .await
    .0
}

#[path = "support/tokens.rs"]
mod tokens;

/// A listed JWT-era token, which works with the scope its row records.
async fn token(pool: &PgPool, org: &str, cache: &str, perms: &[&str]) -> String {
    tokens::register(pool, jwt(org, cache, perms)).await
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn public_compiler_routes_read_existing_private_bucket_objects(pool: PgPool) {
    let public = Arc::new(InMemory::new());
    let private = Arc::new(InMemory::new());
    let storage = Storage::from_stores(public.clone(), private.clone());
    let app = router(fixture_with_storage(&pool, storage).await);
    let cache_id: i32 = sqlx::query_scalar("SELECT id FROM caches WHERE name='public'")
        .fetch_one(&pool)
        .await
        .unwrap();
    let action = "a".repeat(64);
    let bytes = Bytes::from_static(b"existing R2 compiler artifact");
    let output = hex::encode(Sha256::digest(&bytes));
    for product in ["go", "sccache"] {
        let id = format!("existing-{product}");
        let key = format!("{product}/{cache_id}/0/{action}/{id}");
        private
            .put(&key.clone().into(), bytes.clone().into())
            .await
            .unwrap();
        let (extra_column, extra_value) = if product == "go" {
            (",output", ",$6")
        } else {
            ("", "")
        };
        let query = format!(
            "INSERT INTO {product}_entries (id,cache_id,generation,action,r2_key,size,uploaded_at,expires_at{extra_column})
             VALUES ($1,$2,'0',$3,$4,$5,now(),now()+interval '1 day'{extra_value})"
        );
        let mut insert = sqlx::query(sqlx::AssertSqlSafe(query))
            .bind(&id)
            .bind(cache_id)
            .bind(&action)
            .bind(&key)
            .bind(bytes.len() as i64);
        if product == "go" {
            insert = insert.bind(&output);
        }
        insert.execute(&pool).await.unwrap();
        let url = if product == "go" {
            path("public", 'a')
        } else {
            format!("/_api/v1/sccache/alpha/public/a/a/a/{action}")
        };
        for method in ["HEAD", "GET"] {
            let (status, headers, body) = send(&app, method, &url, None, &[], &[]).await;
            assert_eq!(status, StatusCode::OK, "{product} {method}");
            assert_eq!(headers["content-length"], bytes.len().to_string());
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["etag"], format!("\"{id}\""));
            if product == "go" {
                assert_eq!(headers["x-snowstead-output-id"], output);
            }
            assert_eq!(
                body.as_slice(),
                if method == "HEAD" {
                    &[]
                } else {
                    bytes.as_ref()
                }
            );
        }
        assert!(public.head(&key.into()).await.is_err());
    }
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn go_auth_checksum_immutable_replay_and_expiry(pool: PgPool) {
    let storage = common::storage();
    let state = fixture_with_storage(&pool, storage.clone()).await;
    let app = router(state.clone());
    let write = token(&pool, "org_a", "compiler", &["go:write"]).await;
    let read = token(&pool, "org_a", "compiler", &["go:read"]).await;
    let url = path("compiler", 'a');
    assert_eq!(
        send(&app, "GET", &url, None, &[], &[]).await.0,
        StatusCode::UNAUTHORIZED
    );
    for denied in [
        "legacy".to_owned(),
        token(
            &pool,
            "org_a",
            "*",
            &["push", "pull", "sccache:read", "sccache:write"],
        )
        .await,
        token(&pool, "org_b", "*", &["go:read", "go:write"]).await,
        token(&pool, "org_a", "other", &["go:read", "go:write"]).await,
    ] {
        assert_eq!(
            send(&app, "GET", &url, Some(&denied), &[], &[]).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            put(&app, &url, &denied, b"bytes").await,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        send(&app, "GET", &url, Some(&read), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(&app, &url, &read, b"bytes").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(&app, "GET", &path("public", 'a'), None, &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let bytes = b"immutable Go object with independently hashed output";
    let digest = hex::encode(Sha256::digest(bytes));
    assert_eq!(
        send(
            &app,
            "PUT",
            &url,
            Some(&write),
            &[
                ("content-length", "3"),
                ("x-snowstead-output-id", &"0".repeat(64))
            ],
            b"bad"
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // A failed transfer must not commit its output or size. A corrected retry
    // can publish without waiting for the shared reservation to expire.
    assert_eq!(put(&app, &url, &write, bytes).await, StatusCode::CREATED);
    let expiry: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT expires_at FROM go_entries WHERE cache_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(put(&app, &url, &write, bytes).await, StatusCode::NO_CONTENT);
    assert_eq!(
        put(&app, &url, &write, b"different output").await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        send(
            &app,
            "PUT",
            &url,
            Some(&write),
            &[
                ("content-length", &bytes.len().to_string()),
                ("x-snowstead-output-id", &digest)
            ],
            b"short"
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    let app =
        router(AppState::new(pool.clone(), config(), storage, reqwest::Client::new()).unwrap());
    for method in ["HEAD", "GET"] {
        let (status, headers, body) = send(&app, method, &url, Some(&read), &[], &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(headers["x-snowstead-output-id"], digest);
        assert_eq!(headers["cache-control"], "no-store");
        assert_eq!(headers["content-length"], bytes.len().to_string());
        assert!(headers.contains_key("etag"));
        assert_eq!(
            body,
            if method == "HEAD" {
                b"".as_slice()
            } else {
                bytes
            }
        );
    }
    let metered = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Some(metered) =
                sqlx::query_scalar::<_, i64>("SELECT bytes FROM bandwidth_daily WHERE product='go'")
                    .fetch_optional(&pool)
                    .await
                    .unwrap()
            {
                break metered;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("async bandwidth meter must flush compiler download bytes");
    assert_eq!(metered, bytes.len() as i64);
    let after: chrono::DateTime<chrono::Utc> =
        sqlx::query_scalar("SELECT expires_at FROM go_entries WHERE cache_id IS NOT NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after, expiry);
    sqlx::query("UPDATE go_entries SET expires_at=now()-interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, "GET", &url, Some(&read), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(&app, &url, &write, b"new generation of this action").await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(&app, &path("compiler", 'b'), &write, b"").await,
        StatusCode::CREATED
    );
    assert_eq!(
        send(
            &app,
            "PUT",
            &path("compiler", 'c'),
            Some(&write),
            &[
                ("content-length", "67108865"),
                ("x-snowstead-output-id", &digest)
            ],
            &[]
        )
        .await
        .0,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // Lengths and methods are refused the same way on every compiler cache.
    for length in [None, Some("+1")] {
        let mut headers = vec![("x-snowstead-output-id", digest.as_str())];
        headers.extend(length.map(|length| ("content-length", length)));
        assert_eq!(
            send(
                &app,
                "PUT",
                &path("compiler", 'c'),
                Some(&write),
                &headers,
                &[]
            )
            .await
            .0,
            StatusCode::LENGTH_REQUIRED
        );
    }
    for cache in ["compiler", "absent"] {
        let (status, headers, _) = send(&app, "DELETE", &path(cache, 'c'), None, &[], &[]).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(headers["allow"], "GET, HEAD, PUT");
    }
    sqlx::query("DELETE FROM cache_protocols WHERE protocol='go'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, "GET", &url, Some(&read), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn compiler_expiration_is_checked_after_waiting_for_access_recording(pool: PgPool) {
    let app = router(fixture(&pool).await);
    let credential = token(&pool, "org_a", "compiler", &["go:write", "go:read"]).await;
    let url = path("compiler", '9');
    assert_eq!(
        put(&app, &url, &credential, b"expires during read").await,
        StatusCode::CREATED
    );
    for method in ["GET", "HEAD"] {
        sqlx::query(
            "UPDATE go_entries SET expires_at=now()+interval '1 hour',last_accessed_at=NULL",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut lock = pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM go_entries FOR UPDATE")
            .execute(&mut *lock)
            .await
            .unwrap();
        // Access recording is asynchronous and lock-free, so a concurrent row
        // lock on go_entries must never stall GET/HEAD responses.
        let (status, _, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            send(&app, method, &url, Some(&credential), &[], &[]),
        )
        .await
        .expect("read must not block on async access recording");
        assert_eq!(status, StatusCode::OK, "{method}");
        lock.rollback().await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let recorded: bool = sqlx::query_scalar(
                    "SELECT last_accessed_at IS NOT NULL FROM go_entries WHERE cache_id IS NOT NULL",
                )
                .fetch_one(&pool)
                .await
                .unwrap();
                if recorded {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("async access recording must complete once unlocked");
        // Expired entries are refused immediately on GET and HEAD.
        sqlx::query("UPDATE go_entries SET expires_at=now()-interval '1 second'")
            .execute(&pool)
            .await
            .unwrap();
        let (status, _, _) = send(&app, method, &url, Some(&credential), &[], &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method}");
    }
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn failed_duplicate_cannot_expire_an_inflight_compiler_upload(pool: PgPool) {
    let bounded = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap();
    let app = router(fixture(&bounded).await);
    let credential = token(
        &pool,
        "org_a",
        "compiler",
        &["go:write", "go:read", "sccache:write", "sccache:read"],
    )
    .await;
    for product in ["go", "sccache"] {
        let url = if product == "go" {
            path("compiler", '2')
        } else {
            format!("/_api/v1/sccache/alpha/compiler/2/2/2/{}", "2".repeat(64))
        };
        let bytes = b"valid compiler artifact";
        let digest = hex::encode(Sha256::digest(bytes));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        let body = Body::from_stream(
            futures_util::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(&bytes[..5]))])
                .chain(futures_util::stream::once(async move {
                    // Polling the second chunk proves the first has been consumed.
                    started_tx.send(()).unwrap();
                    resume_rx.await.unwrap();
                    Ok::<_, std::io::Error>(Bytes::from_static(&bytes[5..]))
                })),
        );
        let request = Request::builder()
            .method("PUT")
            .uri(&url)
            .header("authorization", format!("Bearer {credential}"))
            .header("content-length", bytes.len())
            .header("x-snowstead-output-id", &digest)
            .body(body)
            .unwrap();
        let task = tokio::spawn(app.clone().oneshot(request));
        tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
            .await
            .unwrap()
            .unwrap();
        // A larger failed duplicate grows the shared byte reservation but
        // must not invalidate the original writer or change its stored size.
        let invalid = if product == "go" {
            vec![b'!'; bytes.len() + 5]
        } else {
            vec![b'!'; bytes.len() - 1]
        };
        let (status, _, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send(
                &app,
                "PUT",
                &url,
                Some(&credential),
                &[
                    ("content-length", &(bytes.len() + 5).to_string()),
                    ("x-snowstead-output-id", &digest),
                ],
                &invalid,
            ),
        )
        .await
        .expect("an in-flight body must not hold the sole SQL connection");
        assert_eq!(status, StatusCode::BAD_REQUEST, "{product}");
        resume_tx.send(()).unwrap();
        let response = task.await.unwrap().unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(status, StatusCode::CREATED, "{product}: {body:?}");
        let (status, _, downloaded) = send(&app, "GET", &url, Some(&credential), &[], &[]).await;
        assert_eq!(status, StatusCode::OK, "{product}");
        assert_eq!(downloaded, bytes, "{product}");
    }
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn compiler_capacity_is_shared_with_nix_and_eviction_keeps_protected_paths(pool: PgPool) {
    let state = fixture(&pool).await;
    let app = router(state.clone());
    let credential = token(
        &pool,
        "org_a",
        "compiler",
        &["go:write", "go:read", "sccache:write", "sccache:read"],
    )
    .await;
    let go = path("compiler", 'e');
    let cc = format!("/_api/v1/sccache/alpha/compiler/f/f/f/{}", "f".repeat(64));
    assert_eq!(
        put(&app, &go, &credential, &[1; 18]).await,
        StatusCode::CREATED
    );
    sqlx::raw_sql("INSERT INTO blob_objects(file_hash,file_size,compression,r2_key) VALUES (repeat('a',64),14,'zstd','fixture');
        INSERT INTO published_paths(cache_id,store_path_hash,store_path,nar_hash,nar_size,blob_object_id,last_pushed_at)
        SELECT c.id,repeat('0',32),'/nix/store/pinned','sha256:fixture',1,b.id,'2001-01-01' FROM caches c CROSS JOIN blob_objects b WHERE c.org_id='org_a' AND c.name='compiler';
        INSERT INTO pins(id,cache_id,name,keep_kind,current_revision) SELECT 'pin',id,'keep','forever',1 FROM caches WHERE org_id='org_a' AND name='compiler';
        INSERT INTO pin_revisions(id,pin_id,revision,store_path) VALUES ('rev','pin',1,'/nix/store/pinned');
        INSERT INTO pin_paths(revision_id,cache_id,store_path_hash) SELECT 'rev',id,repeat('0',32) FROM caches WHERE org_id='org_a' AND name='compiler';
        UPDATE go_entries SET uploaded_at='2000-01-01',last_accessed_at=NULL;
        UPDATE orgs SET storage_limit=35 WHERE id='org_a';").execute(&pool).await.unwrap();
    // Publication does not evict: both entries stay until the evictor runs,
    // which then removes the least recently used entry across products.
    assert_eq!(
        put(&app, &cc, &credential, &[2; 20]).await,
        StatusCode::CREATED
    );
    let live: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM go_entries WHERE cache_id IS NOT NULL)
            +(SELECT count(*) FROM sccache_entries WHERE cache_id IS NOT NULL)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(live, 2);
    assert_eq!(evict(&state, "org_a").await.unwrap(), 18);
    assert_eq!(
        send(&app, "GET", &go, Some(&credential), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
    sqlx::query("UPDATE orgs SET storage_limit=40 WHERE id='org_a'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        put(&app, &go, &credential, &[3; 26]).await,
        StatusCode::CREATED
    );
    assert_eq!(evict(&state, "org_a").await.unwrap(), 20);
    assert_eq!(
        send(&app, "GET", &cc, Some(&credential), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
    // 40 retained bytes against a limit of 30 is past 110%: new artifacts of
    // either product are asked to retry, while a replay starts no upload and passes.
    sqlx::query("UPDATE orgs SET storage_limit=30 WHERE id='org_a'")
        .execute(&pool)
        .await
        .unwrap();
    for (url, bytes) in [(&path("compiler", 'd'), vec![6; 2]), (&cc, vec![6; 2])] {
        assert_eq!(
            put(&app, url, &credential, &bytes).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    assert_eq!(
        put(&app, &go, &credential, &[3; 26]).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        send(&app, "GET", &go, Some(&credential), &[], &[]).await.2,
        vec![3; 26]
    );
    // The evictor removes the replayed entry, never the pinned path, and has
    // nothing further to do once the organization is under its limit.
    assert_eq!(evict(&state, "org_a").await.unwrap(), 26);
    assert_eq!(
        send(&app, "GET", &go, Some(&credential), &[], &[]).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(evict(&state, "org_a").await.unwrap(), 0);
    let pins: i64 = sqlx::query_scalar("SELECT count(*) FROM published_paths")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pins, 1);
    // Temporary Nix job protection counts for both compiler products at
    // upload start and for the evictor. No maintenance run releases this lease.
    sqlx::raw_sql("DELETE FROM pin_paths; UPDATE orgs SET storage_limit=15 WHERE id='org_a';
        INSERT INTO api_tokens(jti,subject,perms_json,created_by,org_id) VALUES('job-token','test','[\"push\"]','test','org_a');
        INSERT INTO push_jobs(id,cache_id,creator,idempotency_key,mode,roots,state,manifest_bytes,authorization_jti,authorization_expires_at)
        SELECT 'job',id,'job-token','job','selected','[]','sealed',1,'job-token',now()+interval '30 minutes' FROM caches WHERE org_id='org_a' AND name='compiler';
        INSERT INTO push_job_members(job_id,store_path_hash,metadata)
        SELECT 'job',store_path_hash,jsonb_build_object('storePath',store_path,'narHash',nar_hash,'narSize',nar_size,'references',references_json::jsonb,'deriver',deriver)
        FROM published_paths;").execute(&pool).await.unwrap();
    let small = path("compiler", 'f');
    assert_eq!(
        put(&app, &small, &credential, &[4; 1]).await,
        StatusCode::CREATED
    );
    // 15 retained bytes meet a limit of 14 without reaching 110% of it, but
    // the protected path alone fills that limit: nothing evictable would help.
    sqlx::query("UPDATE orgs SET storage_limit=14 WHERE id='org_a'")
        .execute(&pool)
        .await
        .unwrap();
    for (url, bytes) in [(&path("compiler", 'd'), vec![6; 2]), (&cc, vec![6; 2])] {
        assert_eq!(
            put(&app, url, &credential, &bytes).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }
    assert_eq!(evict(&state, "org_a").await.unwrap(), 1);
    assert_eq!(
        send(&app, "GET", &small, Some(&credential), &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(evict(&state, "org_a").await.unwrap(), 0);
    let pins: i64 = sqlx::query_scalar("SELECT count(*) FROM published_paths")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pins, 1);
    // Once the job's authorization lapses the path is evictable again: the
    // organization is at its limit, so uploads start and eviction takes it.
    sqlx::query("UPDATE push_jobs SET authorization_expires_at=now()-interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        put(&app, &path("compiler", 'd'), &credential, &[6; 2]).await,
        StatusCode::CREATED
    );
    assert_eq!(evict(&state, "org_a").await.unwrap(), 14);
    assert_eq!(
        send(
            &app,
            "GET",
            &path("compiler", 'd'),
            Some(&credential),
            &[],
            &[]
        )
        .await
        .2,
        vec![6; 2]
    );
    let pins: i64 = sqlx::query_scalar("SELECT count(*) FROM published_paths")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(pins, 0);
    let cleanup: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM object_cleanup WHERE key LIKE '%.narinfo')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !cleanup,
        "narinfo is rendered from SQL; eviction queues no metadata object"
    );
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn new_artifacts_retry_from_110_percent_of_the_limit_until_eviction(pool: PgPool) {
    let state = fixture(&pool).await;
    let app = router(state.clone());
    let credential = token(
        &pool,
        "org_a",
        "compiler",
        &["go:write", "go:read", "sccache:write", "sccache:read"],
    )
    .await;
    let cc = |digit: char| {
        format!(
            "/_api/v1/sccache/alpha/compiler/{digit}/{digit}/{digit}/{}",
            digit.to_string().repeat(64)
        )
    };
    sqlx::query("UPDATE orgs SET storage_limit=100 WHERE id='org_a'")
        .execute(&pool)
        .await
        .unwrap();
    let oldest = path("compiler", '1');
    assert_eq!(
        put(&app, &oldest, &credential, &[1; 60]).await,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE go_entries SET uploaded_at='2000-01-01',last_accessed_at=NULL")
        .execute(&pool)
        .await
        .unwrap();
    // Publication never refuses: 60 + 48 bytes pass the limit of 100.
    assert_eq!(
        put(&app, &path("compiler", '2'), &credential, &[2; 48]).await,
        StatusCode::CREATED
    );
    // At 108 and 109 bytes, under 110%, each product still starts an upload.
    assert_eq!(
        put(&app, &path("compiler", '3'), &credential, &[3; 1]).await,
        StatusCode::CREATED
    );
    assert_eq!(
        put(&app, &cc('4'), &credential, &[4; 1]).await,
        StatusCode::CREATED
    );
    // At exactly 110 bytes neither does until eviction, and nothing was reserved for them.
    for url in [path("compiler", '5'), cc('6')] {
        assert_eq!(
            put(&app, &url, &credential, &[5; 1]).await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    let reserved: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM go_entries)+(SELECT count(*) FROM sccache_entries)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(reserved, 4);
    // The evictor frees the oldest entry only, and uploads start again.
    assert_eq!(evict(&state, "org_a").await.unwrap(), 60);
    assert_eq!(
        send(&app, "GET", &oldest, Some(&credential), &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    for url in [path("compiler", '5'), cc('6')] {
        assert_eq!(
            put(&app, &url, &credential, &[5; 1]).await,
            StatusCode::CREATED
        );
    }
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn compiler_capacity_ignores_pending_nix_attempts(pool: PgPool) {
    let state = fixture(&pool).await;
    let app = router(state.clone());
    let credential = token(&pool, "org_a", "compiler", &["go:write", "go:read"]).await;
    let first = path("compiler", '1');
    let second = path("compiler", '2');
    let third = path("compiler", '3');
    assert_eq!(
        put(&app, &first, &credential, &[1; 6]).await,
        StatusCode::CREATED
    );
    sqlx::raw_sql(
        "UPDATE orgs SET storage_limit=20 WHERE id='org_a';
         INSERT INTO nar_installations(key,operation_id,source_key,file_hash,compression,is_private,file_size,cache_id,expires_at)
         SELECT 'pending-' || c.org_id,'operation','staging',repeat('a',64),'zstd',true,10000,c.id,now()+interval '1 hour'
         FROM caches c WHERE c.name='compiler';
         INSERT INTO nar_installations(key,operation_id,source_key,file_hash,compression,is_private,file_size)
         VALUES ('legacy','legacy','legacy',repeat('b',64),'zstd',true,10000);",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Pending attempts own staging bytes, not retained capacity. Both
    // publications fit despite large same-org, other-org, and legacy attempts.
    assert_eq!(
        put(&app, &second, &credential, &[2; 10]).await,
        StatusCode::CREATED
    );
    assert_eq!(
        send(&app, "GET", &second, Some(&credential), &[], &[])
            .await
            .2,
        vec![2; 10]
    );
    assert_eq!(
        send(&app, "GET", &first, Some(&credential), &[], &[])
            .await
            .2,
        vec![1; 6]
    );
    // The real retained total is 31 bytes. Publication exceeds the limit; the
    // evictor then removes both older entries, without deleting attempts.
    assert_eq!(
        put(&app, &third, &credential, &[3; 15]).await,
        StatusCode::CREATED
    );
    assert_eq!(evict(&state, "org_a").await.unwrap(), 16);
    for url in [&first, &second] {
        assert_eq!(
            send(&app, "GET", url, Some(&credential), &[], &[]).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        send(&app, "GET", &third, Some(&credential), &[], &[])
            .await
            .2,
        vec![3; 15]
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM nar_installations")
            .fetch_one(&pool)
            .await
            .unwrap(),
        3
    );
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn competing_writers_and_recovery_never_replace_or_delete_adopted_bytes(pool: PgPool) {
    let state = fixture(&pool).await;
    let app = router(state);
    let credential = token(
        &pool,
        "org_a",
        "compiler",
        &["go:write", "go:read", "sccache:write", "sccache:read"],
    )
    .await;
    for product in ["go", "sccache"] {
        let url = if product == "go" {
            path("compiler", '1')
        } else {
            format!("/_api/v1/sccache/alpha/compiler/1/1/1/{}", "1".repeat(64))
        };
        let a = b"first";
        let b = b"other";
        let (first, second) = tokio::join!(
            put(&app, &url, &credential, a),
            put(&app, &url, &credential, b)
        );
        let mut statuses = [first, second];
        statuses.sort();
        assert_eq!(statuses[0], StatusCode::CREATED);
        let replay_status = if product == "go" {
            StatusCode::CONFLICT
        } else {
            StatusCode::NO_CONTENT
        };
        assert!(
            statuses[1] == replay_status || statuses[1] == StatusCode::SERVICE_UNAVAILABLE,
            "unexpected competing writer result: {statuses:?}"
        );
        if first == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(put(&app, &url, &credential, a).await, replay_status);
        }
        if second == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(put(&app, &url, &credential, b).await, replay_status);
        }
        let winner = if first == StatusCode::CREATED { a } else { b };
        assert_eq!(
            send(&app, "GET", &url, Some(&credential), &[], &[]).await.2,
            winner
        );
        if product == "sccache" {
            sqlx::query("UPDATE sccache_entries SET uploaded_at=NULL WHERE cache_id IS NOT NULL")
                .execute(&pool)
                .await
                .unwrap();
            assert_eq!(
                put(&app, &url, &credential, b"different size").await,
                StatusCode::CONFLICT
            );
            assert_eq!(
                put(&app, &url, &credential, winner).await,
                StatusCode::NO_CONTENT
            );
            assert_eq!(
                send(&app, "GET", &url, Some(&credential), &[], &[]).await.2,
                winner
            );
        }
        // Model a pre-migration transfer whose file reached storage but whose
        // database acknowledgement was lost. Both retries must recover the
        // same immutable file; neither may reclaim it as a losing attempt.
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE {product}_entries SET stored_at=NULL,uploaded_at=NULL WHERE cache_id IS NOT NULL")))
            .execute(&pool).await.unwrap();
        if product == "sccache" {
            sqlx::query("UPDATE orgs SET storage_limit=10 WHERE id='org_a'")
                .execute(&pool)
                .await
                .unwrap();
            // Existing immutable bytes need no extra staging reservation:
            // conflict handling must take precedence over charging growth.
            assert_eq!(
                put(&app, &url, &credential, &[0; 11]).await,
                StatusCode::CONFLICT
            );
            sqlx::query("UPDATE orgs SET storage_limit=NULL WHERE id='org_a'")
                .execute(&pool)
                .await
                .unwrap();
        }
        let make = || {
            app.clone().oneshot(
                Request::builder()
                    .method("PUT")
                    .uri(&url)
                    .header("authorization", format!("Bearer {credential}"))
                    .header("content-length", winner.len())
                    .header("x-snowstead-output-id", hex::encode(Sha256::digest(winner)))
                    .body(Body::from(Bytes::copy_from_slice(winner)))
                    .unwrap(),
            )
        };
        let (first, second) = tokio::join!(make(), make());
        let statuses = [first.unwrap().status(), second.unwrap().status()];
        assert!(statuses.contains(&StatusCode::NO_CONTENT));
        for status in statuses {
            assert!(matches!(
                status,
                StatusCode::NO_CONTENT | StatusCode::SERVICE_UNAVAILABLE
            ));
            if status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(
                    put(&app, &url, &credential, winner).await,
                    StatusCode::NO_CONTENT
                );
            }
        }
        assert_eq!(
            send(&app, "GET", &url, Some(&credential), &[], &[]).await.2,
            winner
        );
    }
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn a_committed_upload_wakes_the_eviction_worker(pool: PgPool) {
    use std::time::Duration;

    let state = fixture(&pool).await;
    let app = router(state.clone());
    let credential = token(&pool, "org_a", "compiler", &["go:write", "go:read"]).await;
    sqlx::query("UPDATE orgs SET storage_limit=20 WHERE id='org_a'")
        .execute(&pool)
        .await
        .unwrap();
    // The timer fires once at startup, finds nothing, and then not again
    // within this test: only a wake can cause what follows.
    let stop = tokio_util::sync::CancellationToken::new();
    let worker = tokio::spawn(snowstead_server::capacity::run(
        state.clone(),
        stop.clone(),
        Duration::from_secs(3600),
    ));
    let older = path("compiler", '1');
    let newer = path("compiler", '2');
    assert_eq!(
        put(&app, &older, &credential, &[1; 15]).await,
        StatusCode::CREATED
    );
    sqlx::query("UPDATE go_entries SET uploaded_at='2000-01-01',last_accessed_at=NULL")
        .execute(&pool)
        .await
        .unwrap();
    // The second upload is admitted under the limit and commits over it.
    assert_eq!(
        put(&app, &newer, &credential, &[2; 15]).await,
        StatusCode::CREATED
    );
    // Observe through SQL: a read would count as a use and reorder the two.
    tokio::time::timeout(Duration::from_secs(5), async {
        while sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM go_entries WHERE cache_id IS NOT NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
            != 1
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the commit must wake the worker without waiting for its timer");
    assert_eq!(
        send(&app, "GET", &older, Some(&credential), &[], &[])
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        send(&app, "GET", &newer, Some(&credential), &[], &[])
            .await
            .2,
        vec![2; 15]
    );
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("cancellation must stop the worker")
        .unwrap();
}
