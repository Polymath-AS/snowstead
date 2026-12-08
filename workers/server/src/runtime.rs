//! Shared startup validation for standalone and composed API hosts.
use crate::{
    AppState,
    config::{Config, connect_pool},
    migrations,
    storage::Storage,
};
use sqlx::PgPool;

/// Build the cache state from the host's primary pool and configuration.
/// Migrations remain an explicit operator action, not a startup side effect.
pub async fn application_state(pool: PgPool, config: Config) -> anyhow::Result<AppState> {
    migrations::check_upload_cutover(&pool).await?;
    config.validate_auth()?;
    if config.jwt_secret.is_empty() {
        let live: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM api_tokens WHERE secret_hash IS NULL \
             AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW()))",
        )
        .fetch_one(&pool)
        .await
        .map_err(|_| anyhow::anyhow!("Reading API tokens failed; run migrations first"))?;
        anyhow::ensure!(
            !live,
            "JWT_SECRET is required while unrevoked JWT-era API tokens exist"
        );
    }
    let storage = Storage::new(&config)?;
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()?;
    let mut state = AppState::new(pool, config, storage, http)?;
    match std::env::var("DATABASE_READ_URL") {
        Ok(raw) => {
            let urls: Vec<&str> = raw
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|url| !url.is_empty())
                .collect();
            if !urls.is_empty() {
                let max_connections: u32 = std::env::var("DATABASE_READ_MAX_CONNECTIONS")
                    .unwrap_or_else(|_| "8".to_owned())
                    .parse()?;
                anyhow::ensure!(
                    max_connections > 0,
                    "DATABASE_READ_MAX_CONNECTIONS must be positive"
                );
                let count = u32::try_from(urls.len()).unwrap_or(u32::MAX);
                let per_replica = (max_connections / count).max(1);
                let min_connections = 2.min(per_replica);
                let mut pools = Vec::with_capacity(urls.len());
                for url in urls {
                    let pool = connect_pool(url, per_replica, min_connections)
                        .await
                        .map_err(|_| anyhow::anyhow!("Read database connection failed"))?;
                    pools.push(pool);
                }
                state.set_read_pools(pools);
            }
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(_) => anyhow::bail!("DATABASE_READ_URL must be valid Unicode"),
    }
    Ok(state)
}
