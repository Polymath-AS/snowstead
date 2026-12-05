mod common;

#[path = "support/web.rs"]
mod web;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
    response::Response,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::{Value, json};
use sha2::Sha256;
use snowstead_server::{AppState, config::Config, router, storage::Storage};
use sqlx::PgPool;
use std::time::Duration;
use tower::ServiceExt;

const CDN: &str = "https://cdn.example.test";

fn credential() -> String {
    let claims = json!({"jti":"reads-test", "sub":"test", "iss":"snowstead", "aud":"snowstead",
        "iat":1, "org":"org_alpha", "caches":["secret"], "perms":["pull"]});
    let input = format!(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.{}",
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(b"read-test-secret").unwrap();
    mac.update(input.as_bytes());
    format!(
        "Bearer {input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

async fn fixture(pool: &PgPool, origin: &str, storage: Storage) -> AppState {
    sqlx::raw_sql("INSERT INTO orgs (id,slug) VALUES ('org_alpha','alpha');
        -- The JWT credential() presents is listed, with the scope its claims name.
        INSERT INTO api_tokens (jti,subject,org_id,created_by) VALUES ('reads-test','test','org_alpha','test');
        INSERT INTO token_permissions (token_jti,permission,position) VALUES ('reads-test','pull',1);
        INSERT INTO token_caches (token_jti,pattern) VALUES ('reads-test','secret');
        INSERT INTO caches (name,org_id,is_public) VALUES
        ('main','org_alpha',true),('secret','org_alpha',false),('empty','org_alpha',true);
        INSERT INTO cache_protocols (cache_id,protocol) SELECT id,'nix' FROM caches;
        INSERT INTO blob_objects (file_hash,file_size,compression,r2_key)
        VALUES (repeat('a',64),32,'zstd','nar/legacy');
        INSERT INTO published_paths (cache_id,store_path_hash,store_path,nar_hash,nar_size,blob_object_id)
        SELECT c.id,repeat('0',32),'/nix/store/test','sha256:' || repeat('0',64),32,b.id
        FROM caches c CROSS JOIN blob_objects b WHERE c.name IN ('main','secret');")
        .execute(pool).await.unwrap();
    AppState::new(
        pool.clone(),
        Config {
            admin_secret: "operator-secret".into(),
            jwt_secret: "read-test-secret".into(),
            signing_master_key: STANDARD.encode([42; 32]),
            signing_key_name: "reads-test".into(),
            public_cache_origin: origin.into(),
            ..Default::default()
        },
        storage,
        reqwest::Client::new(),
    )
    .unwrap()
}

async fn read(app: &Router, method: &str, path: &str, headers: &[(&str, &str)]) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    tokio::time::timeout(
        Duration::from_secs(5),
        app.clone().oneshot(request.body(Body::empty()).unwrap()),
    )
    .await
    .expect("read touched blocked storage or exceeded deadline")
    .unwrap()
}

async fn text(response: Response) -> String {
    String::from_utf8(
        to_bytes(response.into_body(), 16384)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap()
}

async fn signing_post(app: &Router, path: &str, body: Value) -> Value {
    let (path, credential) = web::dashboard("POST", path, "operator-secret", None);
    let response = app
        .clone()
        .oneshot(
            credential
                .apply(Request::builder().method("POST").uri(path.as_str()))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(response.status().is_success());
    serde_json::from_str(&text(response).await).unwrap()
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn stale_objects_never_override_current_public_metadata_or_signing(pool: PgPool) {
    let storage = common::storage();
    let state = fixture(&pool, CDN, storage.clone()).await;
    let app = router(state.clone());
    let path = format!("/alpha/main/{}.narinfo", "0".repeat(32));
    storage
        .put(false, path.trim_start_matches('/'), b"stale metadata")
        .await
        .unwrap();
    storage
        .put(false, "alpha/main/nix-cache-info", b"stale cache info")
        .await
        .unwrap();
    assert_eq!(
        text(read(&app, "GET", "/alpha/main/nix-cache-info", &[]).await).await,
        "StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 40\n"
    );
    let initial = read(&app, "GET", &path, &[]).await;
    let mut etag = initial.headers()[header::ETAG].to_str().unwrap().to_owned();
    assert!(text(initial).await.contains("NarSize: 32\n"));
    sqlx::query("UPDATE published_paths SET nar_size=99,system='current-system',signatures_json='[\"upstream:kept\"]' WHERE cache_id=(SELECT id FROM caches WHERE name='main')")
        .execute(&pool).await.unwrap();
    let response = read(&app, "GET", &path, &[("if-none-match", &etag)]).await;
    assert_eq!(response.status(), StatusCode::OK);
    etag = response.headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_owned();
    let current = text(response).await;
    assert!(current.contains("NarSize: 99\n"));
    assert!(current.contains("System: current-system\n"));
    assert!(current.contains("Sig: upstream:kept\n"));
    let keys = "/_api/v1/orgs/org_alpha/caches/main/signing-keys";
    let mut trusted = Vec::new();
    for _ in 0..2 {
        let key = signing_post(&app, keys, json!({})).await;
        trusted.push(key["publicKey"].as_str().unwrap().to_owned());
        signing_post(
            &app,
            &format!("{keys}/{}/activate", key["id"].as_str().unwrap()),
            json!({"trustedPublicKeys":trusted}),
        )
        .await;
        let response = read(&app, "GET", &path, &[("if-none-match", &etag)]).await;
        assert_eq!(response.status(), StatusCode::OK);
        let next = response.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_owned();
        assert_ne!(etag, next);
        assert!(!response.headers().contains_key(header::LAST_MODIFIED));
        let body = text(response).await;
        assert!(body.contains(&format!(
            "Sig: {}:",
            trusted.last().unwrap().split_once(':').unwrap().0
        )));
        etag = next;
        for method in ["GET", "HEAD"] {
            let response = read(&app, method, &path, &[("if-none-match", &etag)]).await;
            assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
            assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
            assert!(text(response).await.is_empty());
        }
    }
    sqlx::query(
        "DELETE FROM published_paths WHERE cache_id=(SELECT id FROM caches WHERE name='main')",
    )
    .execute(&pool)
    .await
    .unwrap();
    for method in ["GET", "HEAD"] {
        let response = read(&app, method, &path, &[("if-none-match", &etag)]).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert!(!response.headers().contains_key(header::LOCATION));
    }
    state.finish_background().await;
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn nar_delivery_uses_only_admitted_bucket_pointer(pool: PgPool) {
    let storage = common::storage();
    let state = fixture(&pool, CDN, storage.clone()).await;
    let app = router(state.clone());
    let hash = "a".repeat(64);
    let public = format!("nar/objects/01900000-0000-7000-8000-000000000001/{hash}/zstd.nar");
    let private = format!("nars/objects/01900000-0000-7000-8000-000000000002/{hash}/zstd.nar");
    let scoped = format!("/alpha/main/nar/{hash}/zstd.nar");
    let global = format!("/nar/{hash}/zstd.nar");
    let secret = format!("/alpha/secret/nar/{hash}/zstd.nar");
    let credential = credential();
    let auth = [("authorization", credential.as_str())];
    storage.put(true, &private, b"private bytes").await.unwrap();
    sqlx::query("UPDATE blob_objects SET r2_key=$1,private_key=$1")
        .bind(&private)
        .execute(&pool)
        .await
        .unwrap();
    for method in ["GET", "HEAD"] {
        for path in [&scoped, &global] {
            assert_eq!(
                read(&app, method, path, &[]).await.status(),
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                read(&app, method, path, &[("x-snowstead-cdn-read", "1")])
                    .await
                    .status(),
                StatusCode::NOT_FOUND
            );
        }
        assert_eq!(
            read(&app, method, &secret, &auth).await.status(),
            StatusCode::OK
        );
    }
    sqlx::query("UPDATE blob_objects SET public_key=$1")
        .bind(&public)
        .execute(&pool)
        .await
        .unwrap();
    for method in ["GET", "HEAD"] {
        for path in [&scoped, &global] {
            let response = read(&app, method, path, &[]).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(
                response.headers()[header::LOCATION],
                format!("{CDN}/{public}")
            );
            let response = read(&app, method, path, &[("x-snowstead-cdn-read", "1")]).await;
            assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
            assert_eq!(
                response.headers()[header::LOCATION],
                format!("{CDN}/{public}")
            );
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!response.headers().contains_key("x-snowstead-cdn-read"));
        }
        assert_eq!(
            read(
                &app,
                method,
                &format!("/alpha/empty/nar/{hash}/zstd.nar"),
                &[]
            )
            .await
            .status(),
            StatusCode::NOT_FOUND
        );
    }
    // Without a CDN, public reads still use the public bucket and pointer.
    storage.put(false, &public, b"public bytes").await.unwrap();
    let direct = router(
        AppState::new(
            pool.clone(),
            Config::default(),
            storage.clone(),
            reqwest::Client::new(),
        )
        .unwrap(),
    );
    assert_eq!(
        text(read(&direct, "GET", &scoped, &[]).await).await,
        "public bytes"
    );
    assert_eq!(
        text(read(&app, "GET", &secret, &auth).await).await,
        "private bytes"
    );
    sqlx::query("UPDATE blob_objects SET private_key=NULL")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        read(&app, "GET", &secret, &auth).await.status(),
        StatusCode::NOT_FOUND
    );
    // Legacy rows alone retain canonical fallback, independently per bucket.
    sqlx::query("UPDATE blob_objects SET public_key=NULL,r2_key='legacy'")
        .execute(&pool)
        .await
        .unwrap();
    storage
        .put(
            true,
            &format!("nars/sha256/{hash}/zstd.nar"),
            b"legacy private",
        )
        .await
        .unwrap();
    assert_eq!(
        text(read(&app, "GET", &secret, &auth).await).await,
        "legacy private"
    );
    let response = read(&app, "GET", &global, &[]).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        response.headers()[header::LOCATION],
        format!("{CDN}/nar/{hash}/zstd.nar")
    );
    sqlx::query(
        "DELETE FROM published_paths WHERE cache_id=(SELECT id FROM caches WHERE name='main')",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        read(&app, "GET", &global, &[]).await.status(),
        StatusCode::NOT_FOUND
    );
    state.finish_background().await;
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn narinfo_reads_send_an_access_stamp_only_when_due(pool: PgPool) {
    let state = fixture(&pool, CDN, common::storage()).await;
    let app = router(state.clone());
    // A statement trigger sees every UPDATE sent, even one that matches no
    // row, so a stamp skipped by the reader differs from one skipped in SQL.
    sqlx::raw_sql(
        "CREATE TABLE stamp_updates (id SERIAL PRIMARY KEY);
        CREATE FUNCTION count_stamp_update() RETURNS trigger LANGUAGE plpgsql AS
        $$ BEGIN INSERT INTO stamp_updates DEFAULT VALUES; RETURN NULL; END $$;
        CREATE TRIGGER count_stamp_update BEFORE UPDATE ON published_paths
        FOR EACH STATEMENT EXECUTE FUNCTION count_stamp_update();",
    )
    .execute(&pool)
    .await
    .unwrap();
    let credential = credential();
    let hit = format!("{}.narinfo", "0".repeat(32));
    let miss = format!("{}.narinfo", "1".repeat(32));
    let reads = async |method: &str, file: &str, status: StatusCode| {
        for (cache, headers) in [
            ("main", &[][..]),
            ("secret", &[("authorization", credential.as_str())][..]),
        ] {
            let response = read(&app, method, &format!("/alpha/{cache}/{file}"), headers).await;
            assert_eq!(response.status(), status, "{method} {cache}/{file}");
        }
        state.finish_background().await;
    };
    let sent = async || {
        sqlx::query_scalar::<_, i64>(
            "WITH sent AS (DELETE FROM stamp_updates RETURNING 1) SELECT count(*) FROM sent",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let fresh = async || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM published_paths WHERE last_accessed_at > NOW() - INTERVAL '1 minute'",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    // Never-read paths are due, and a miss has nothing to stamp.
    reads("GET", &miss, StatusCode::NOT_FOUND).await;
    assert_eq!(sent().await, 0);
    reads("GET", &hit, StatusCode::OK).await;
    assert_eq!((sent().await, fresh().await), (2, 2));
    // Within five minutes of the last stamp a hit sends nothing.
    for age in ["0 minutes", "4 minutes"] {
        sqlx::query("UPDATE published_paths SET last_accessed_at=NOW() - $1::interval")
            .bind(age)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(sent().await, 1);
        for method in ["GET", "HEAD"] {
            reads(method, &hit, StatusCode::OK).await;
        }
        assert_eq!(sent().await, 0, "{age}");
    }
    // An older stamp is due again, but never for a rejected private read.
    sqlx::query("UPDATE published_paths SET last_accessed_at=NOW() - INTERVAL '6 minutes'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!((sent().await, fresh().await), (1, 0));
    let denied = read(&app, "GET", &format!("/alpha/secret/{hit}"), &[]).await;
    assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
    state.finish_background().await;
    assert_eq!(sent().await, 0);
    reads("HEAD", &hit, StatusCode::OK).await;
    assert_eq!((sent().await, fresh().await), (2, 2));
}

#[sqlx::test(migrator = "snowstead_server::migrations::MIGRATOR")]
async fn private_nar_streams_wide_frames_and_meters_beside_the_response(pool: PgPool) {
    use futures_util::StreamExt;
    let storage = common::storage();
    let state = fixture(&pool, CDN, storage.clone()).await;
    let app = router(state.clone());
    let hash = "a".repeat(64);
    let bytes: Vec<u8> = (0..(1 << 20) + 1).map(|i| i as u8).collect();
    storage
        .put(true, &format!("nars/sha256/{hash}/zstd.nar"), &bytes)
        .await
        .unwrap();
    let path = format!("/alpha/secret/nar/{hash}/zstd.nar");
    let credential = credential();
    let auth = [("authorization", credential.as_str())];
    // Metering is async lock-free background work; poll briefly for flush.
    let metered = async |expected: Option<i64>| {
        for _ in 0..50 {
            let current = sqlx::query_scalar::<_, Option<i64>>(
                "SELECT sum(bytes)::bigint FROM bandwidth_daily",
            )
            .fetch_one(&pool)
            .await
            .unwrap();
            if current == expected {
                return current;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        sqlx::query_scalar::<_, Option<i64>>("SELECT sum(bytes)::bigint FROM bandwidth_daily")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let response = read(&app, "HEAD", &path, &auth).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_LENGTH],
        bytes.len().to_string()
    );
    assert_eq!(
        read(&app, "GET", &path, &[]).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(metered(None).await, None);
    let response = read(&app, "GET", &path, &auth).await;
    assert_eq!(response.status(), StatusCode::OK);
    let mut frames = response.into_body().into_data_stream();
    let (mut body, mut widest) = (Vec::new(), 0);
    while let Some(frame) = frames.next().await {
        let frame = frame.unwrap();
        widest = widest.max(frame.len());
        body.extend_from_slice(&frame);
    }
    assert!(body == bytes);
    assert!(
        widest >= 256 * 1024,
        "expected wide stream frames, got {widest}"
    );
    assert_eq!(
        metered(Some(bytes.len() as i64)).await,
        Some(bytes.len() as i64)
    );
    // The admitted transfer counts in full at its start, read or not.
    drop(read(&app, "GET", &path, &auth).await);
    assert_eq!(
        metered(Some(2 * bytes.len() as i64)).await,
        Some(2 * bytes.len() as i64)
    );
    state.finish_background().await;
}
