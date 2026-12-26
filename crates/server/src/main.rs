use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use forge_artifacts_core::{
    ArtifactRegistry, AuthConfig, JanitorConfig, ObjectStore, OidcConfig, OidcExchange, R2Config,
    R2ObjectStore, RegistryConfig, DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS,
    DEFAULT_MAX_GLOBAL_R2_PARTS, DEFAULT_MAX_TERMINAL_ENTRIES, DEFAULT_RSS_WARN_BYTES,
    DEFAULT_TERMINAL_METADATA_RETENTION_SECS,
};
use forge_artifacts_server::{build_router, spawn_background_janitor, AppState};
use tracing::info;
use tracing_subscriber::EnvFilter;

fn env_u64(key: &str, default: u64) -> u64 {
    env::var(key)
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_csv_pair(primary: &str, fallback: &str) -> Option<String> {
    let mut parts = Vec::new();
    for key in [primary, fallback] {
        if let Ok(v) = env::var(key) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(","))
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info")),
        )
        .json()
        .init();

    let port = env_u64("PORT", 8080) as u16;
    let bind_addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;

    let spool_dir =
        PathBuf::from(env::var("SPOOL_DIR").unwrap_or_else(|_| "/var/data/spool".to_string()));
    let registry_cfg = RegistryConfig {
        spool_dir,
        max_artifact_bytes: env_u64("MAX_ARTIFACT_BYTES", 2 * 1024 * 1024 * 1024),
        max_spool_bytes: env_u64("MAX_SPOOL_BYTES", 8 * 1024 * 1024 * 1024),
        default_ttl_secs: env_u64("DEFAULT_TTL_SECS", 24 * 3600),
        max_ttl_secs: env_u64("MAX_TTL_SECS", 72 * 3600),
        pending_timeout: Duration::from_secs(env_u64("PENDING_TIMEOUT_SECS", 900)),
        upload_stall_timeout: Duration::from_secs(env_u64("UPLOAD_STALL_TIMEOUT_SECS", 300)),
        reader_stall_timeout: Duration::from_secs(env_u64("READER_STALL_TIMEOUT_SECS", 360)),
        lease_reservation_ttl: Duration::from_secs(env_u64("LEASE_RESERVATION_TTL_SECS", 90)),
        presign_ttl_secs: env_u64("PRESIGN_TTL_SECS", 900),
        r2_commit_retries: env_u64("R2_COMMIT_RETRIES", 3) as usize,
        r2_commit_retry_backoff: Duration::from_millis(500),
        r2_part_size: env_u64("R2_MULTIPART_PART_SIZE", 8 * 1024 * 1024),
        r2_max_concurrent_parts: env_u64("R2_MAX_CONCURRENT_PARTS", 3) as usize,
        max_global_r2_parts: env_u64("MAX_GLOBAL_R2_PARTS", DEFAULT_MAX_GLOBAL_R2_PARTS as u64)
            .max(1) as usize,
        direct_r2_min_bytes: env_u64("DIRECT_R2_MIN_BYTES", 8 * 1024 * 1024),
        terminal_metadata_retention: Duration::from_secs(env_u64(
            "TERMINAL_METADATA_RETENTION_SECS",
            DEFAULT_TERMINAL_METADATA_RETENTION_SECS,
        )),
        max_terminal_entries: env_u64("MAX_TERMINAL_ENTRIES", DEFAULT_MAX_TERMINAL_ENTRIES as u64)
            as usize,
        rss_warn_bytes: env_u64("RSS_WARN_BYTES", DEFAULT_RSS_WARN_BYTES),
        direct_r2_session_timeout: Duration::from_secs(env_u64(
            "DIRECT_R2_SESSION_TIMEOUT_SECS",
            DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS,
        )),
    };

    let janitor_cfg = JanitorConfig {
        spool_interval: Duration::from_secs(env_u64("JANITOR_SPOOL_INTERVAL_SECS", 15)),
        r2_interval: Duration::from_secs(env_u64("JANITOR_R2_INTERVAL_SECS", 300)),
        max_r2_bytes: env_u64("MAX_R2_BYTES", 8 * 1024 * 1024 * 1024),
        fallback_r2_ttl: Duration::from_secs(env_u64("FALLBACK_R2_TTL_SECS", 24 * 3600)),
        multipart_abort_age: Duration::from_secs(env_u64("MULTIPART_ABORT_AGE_SECS", 3600)),
        failed_metadata_retention: Duration::from_secs(env_u64("FAILED_RETENTION_SECS", 600)),
        restart_grace: Duration::from_secs(registry_cfg.presign_ttl_secs.clamp(60, 7 * 24 * 3600)),
    };

    let upload_csv = env_csv_pair("ARTIFACTS_UPLOAD_TOKENS", "ARTIFACTS_UPLOAD_TOKEN");
    let download_csv = env_csv_pair("ARTIFACTS_DOWNLOAD_TOKENS", "ARTIFACTS_DOWNLOAD_TOKEN");
    let admin_csv = env_csv_pair("ARTIFACTS_ADMIN_TOKENS", "ARTIFACTS_ADMIN_TOKEN");

    let mut auth = AuthConfig::from_csv_env(
        upload_csv.as_deref(),
        download_csv.as_deref(),
        admin_csv.as_deref(),
    );

    if let Ok(scoped_json) = env::var("ARTIFACTS_SCOPED_TOKENS_JSON") {
        if !scoped_json.trim().is_empty() {
            auth = auth
                .with_scoped_tokens_json(&scoped_json)
                .map_err(|e| format!("failed to parse ARTIFACTS_SCOPED_TOKENS_JSON: {e}"))?;
        }
    }

    if let Ok(signing_secret) = env::var("ARTIFACTS_OIDC_SIGNING_SECRET") {
        let trimmed = signing_secret.trim();
        if !trimmed.is_empty() {
            let audience = env::var("ARTIFACTS_OIDC_AUDIENCE").ok();
            let allowed_owners: Vec<String> = env::var("ARTIFACTS_OIDC_ALLOWED_OWNERS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let jwks_url = env::var("ARTIFACTS_OIDC_JWKS_URL").ok();
            let token_ttl_secs = env::var("ARTIFACTS_OIDC_TOKEN_TTL_SECS")
                .ok()
                .and_then(|v| v.parse::<u64>().ok());
            let oidc_cfg = OidcConfig::new(
                trimmed.as_bytes().to_vec(),
                audience,
                allowed_owners,
                jwks_url,
                token_ttl_secs,
            );
            info!(
                audience = %oidc_cfg.audience,
                allowed_owners = ?oidc_cfg.allowed_owners,
                jwks_url = %oidc_cfg.jwks_url,
                token_ttl_secs = oidc_cfg.token_ttl_secs,
                "GitHub Actions OIDC exchange enabled"
            );
            let exchange = OidcExchange::new(oidc_cfg)?;
            auth = auth.with_oidc(exchange);
        }
    }

    if !auth.has_any_tokens() {
        return Err(
            "refusing to start without ARTIFACTS_ADMIN_TOKENS / ARTIFACTS_UPLOAD_TOKENS / ARTIFACTS_DOWNLOAD_TOKENS / ARTIFACTS_SCOPED_TOKENS_JSON / ARTIFACTS_OIDC_SIGNING_SECRET"
                .into(),
        );
    }

    let store: Arc<dyn ObjectStore> = {
        let endpoint = env::var("R2_ENDPOINT")
            .or_else(|_| {
                env::var("CLOUDFLARE_ACCOUNT_ID")
                    .map(|id| format!("https://{id}.r2.cloudflarestorage.com"))
            })
            .map_err(|_| "R2_ENDPOINT or CLOUDFLARE_ACCOUNT_ID must be set")?;
        let bucket = env::var("R2_BUCKET").unwrap_or_else(|_| "forge-ci-artifacts".to_string());
        let access_key_id =
            env::var("R2_ACCESS_KEY_ID").map_err(|_| "R2_ACCESS_KEY_ID must be set")?;
        let secret_access_key =
            env::var("R2_SECRET_ACCESS_KEY").map_err(|_| "R2_SECRET_ACCESS_KEY must be set")?;
        let region = env::var("R2_REGION").unwrap_or_else(|_| "auto".to_string());
        Arc::new(R2ObjectStore::new(R2Config {
            endpoint,
            bucket,
            access_key_id,
            secret_access_key,
            region,
        })?)
    };

    let registry = Arc::new(ArtifactRegistry::new(registry_cfg, store).await?);
    let state = AppState {
        registry,
        auth: Arc::new(auth),
        janitor: janitor_cfg,
    };

    let _janitor_guard = spawn_background_janitor(state.clone());

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, "artifacts.forge-ci.com listening");
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("received shutdown signal");
}
