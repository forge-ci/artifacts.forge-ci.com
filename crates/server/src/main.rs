use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use forge_artifacts_core::{
    ArtifactRegistry, AuthConfig, JanitorConfig, ObjectStore, R2Config, R2ObjectStore,
    RegistryConfig,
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
        pending_timeout: Duration::from_secs(env_u64("PENDING_TIMEOUT_SECS", 180)),
        upload_stall_timeout: Duration::from_secs(env_u64("UPLOAD_STALL_TIMEOUT_SECS", 120)),
        reader_stall_timeout: Duration::from_secs(env_u64("READER_STALL_TIMEOUT_SECS", 240)),
        lease_reservation_ttl: Duration::from_secs(env_u64("LEASE_RESERVATION_TTL_SECS", 90)),
        presign_ttl_secs: env_u64("PRESIGN_TTL_SECS", 900),
        r2_commit_retries: env_u64("R2_COMMIT_RETRIES", 3) as usize,
        r2_commit_retry_backoff: Duration::from_millis(500),
    };

    let janitor_cfg = JanitorConfig {
        spool_interval: Duration::from_secs(env_u64("JANITOR_SPOOL_INTERVAL_SECS", 15)),
        r2_interval: Duration::from_secs(env_u64("JANITOR_R2_INTERVAL_SECS", 300)),
        max_r2_bytes: env_u64("MAX_R2_BYTES", 8 * 1024 * 1024 * 1024),
        fallback_r2_ttl: Duration::from_secs(env_u64("FALLBACK_R2_TTL_SECS", 24 * 3600)),
        multipart_abort_age: Duration::from_secs(env_u64("MULTIPART_ABORT_AGE_SECS", 3600)),
        failed_metadata_retention: Duration::from_secs(env_u64("FAILED_RETENTION_SECS", 600)),
    };

    let auth = AuthConfig::from_csv_env(
        env::var("ARTIFACTS_UPLOAD_TOKENS").ok().as_deref(),
        env::var("ARTIFACTS_DOWNLOAD_TOKENS").ok().as_deref(),
        env::var("ARTIFACTS_ADMIN_TOKENS").ok().as_deref(),
    );
    if !auth.has_any_tokens() {
        return Err(
            "refusing to start without ARTIFACTS_ADMIN_TOKENS / ARTIFACTS_UPLOAD_TOKENS / ARTIFACTS_DOWNLOAD_TOKENS"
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
