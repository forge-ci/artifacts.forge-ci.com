use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use forge_artifacts_core::{
    ArtifactRegistry, AuthConfig, EnvKey, JanitorConfig, ObjectStore, OidcConfig, OidcExchange,
    R2Config, R2ObjectStore, RegistryConfig, DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS,
    DEFAULT_MAX_GLOBAL_R2_PARTS, DEFAULT_MAX_TERMINAL_ENTRIES, DEFAULT_RSS_WARN_BYTES,
    DEFAULT_TERMINAL_METADATA_RETENTION_SECS,
};
use forge_artifacts_server::{build_router, spawn_background_janitor, AppState};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info")),
        )
        .json()
        .init();

    let port = EnvKey::Port.get_u64_or(8080) as u16;
    let bind_addr: SocketAddr = format!("0.0.0.0:{port}").parse()?;

    let spool_dir = EnvKey::SpoolDir.get_path_or("/var/data/spool");
    let registry_cfg = RegistryConfig {
        spool_dir,
        max_artifact_bytes: EnvKey::MaxArtifactBytes.get_u64_or(2 * 1024 * 1024 * 1024),
        max_spool_bytes: EnvKey::MaxSpoolBytes.get_u64_or(8 * 1024 * 1024 * 1024),
        default_ttl_secs: EnvKey::DefaultTtlSecs.get_u64_or(24 * 3600),
        max_ttl_secs: EnvKey::MaxTtlSecs.get_u64_or(72 * 3600),
        pending_timeout: Duration::from_secs(EnvKey::PendingTimeoutSecs.get_u64_or(900)),
        upload_stall_timeout: Duration::from_secs(EnvKey::UploadStallTimeoutSecs.get_u64_or(300)),
        reader_stall_timeout: Duration::from_secs(EnvKey::ReaderStallTimeoutSecs.get_u64_or(360)),
        abandoned_upload_after: Duration::from_secs(EnvKey::AbandonedUploadSecs.get_u64_or(30)),
        lease_reservation_ttl: Duration::from_secs(EnvKey::LeaseReservationTtlSecs.get_u64_or(90)),
        presign_ttl_secs: EnvKey::PresignTtlSecs.get_u64_or(900),
        r2_commit_retries: EnvKey::R2CommitRetries.get_u64_or(3) as usize,
        r2_commit_retry_backoff: Duration::from_millis(500),
        r2_part_size: EnvKey::R2MultipartPartSize.get_u64_or(8 * 1024 * 1024),
        r2_max_concurrent_parts: EnvKey::R2MaxConcurrentParts.get_u64_or(3) as usize,
        max_global_r2_parts: EnvKey::MaxGlobalR2Parts
            .get_u64_or(DEFAULT_MAX_GLOBAL_R2_PARTS as u64)
            .max(1) as usize,
        direct_r2_min_bytes: EnvKey::DirectR2MinBytes.get_u64_or(8 * 1024 * 1024),
        terminal_metadata_retention: Duration::from_secs(
            EnvKey::TerminalMetadataRetentionSecs
                .get_u64_or(DEFAULT_TERMINAL_METADATA_RETENTION_SECS),
        ),
        max_terminal_entries: EnvKey::MaxTerminalEntries
            .get_u64_or(DEFAULT_MAX_TERMINAL_ENTRIES as u64) as usize,
        rss_warn_bytes: EnvKey::RssWarnBytes.get_u64_or(DEFAULT_RSS_WARN_BYTES),
        direct_r2_session_timeout: Duration::from_secs(
            EnvKey::DirectR2SessionTimeoutSecs.get_u64_or(DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS),
        ),
    };

    let janitor_cfg = JanitorConfig {
        spool_interval: Duration::from_secs(EnvKey::JanitorSpoolIntervalSecs.get_u64_or(15)),
        r2_interval: Duration::from_secs(EnvKey::JanitorR2IntervalSecs.get_u64_or(300)),
        max_r2_bytes: EnvKey::MaxR2Bytes.get_u64_or(8 * 1024 * 1024 * 1024),
        fallback_r2_ttl: Duration::from_secs(EnvKey::FallbackR2TtlSecs.get_u64_or(24 * 3600)),
        multipart_abort_age: Duration::from_secs(EnvKey::MultipartAbortAgeSecs.get_u64_or(3600)),
        failed_metadata_retention: Duration::from_secs(EnvKey::FailedRetentionSecs.get_u64_or(600)),
        restart_grace: Duration::from_secs(registry_cfg.presign_ttl_secs.clamp(60, 7 * 24 * 3600)),
    };

    let upload_csv =
        EnvKey::get_csv_pair(EnvKey::ArtifactsUploadTokens, EnvKey::ArtifactsUploadToken);
    let download_csv = EnvKey::get_csv_pair(
        EnvKey::ArtifactsDownloadTokens,
        EnvKey::ArtifactsDownloadToken,
    );
    let admin_csv = EnvKey::get_csv_pair(EnvKey::ArtifactsAdminTokens, EnvKey::ArtifactsAdminToken);

    let mut auth = AuthConfig::from_csv_env(
        upload_csv.as_deref(),
        download_csv.as_deref(),
        admin_csv.as_deref(),
    );

    if let Some(scoped_json) = EnvKey::ArtifactsScopedTokensJson.get_non_empty() {
        auth = auth
            .with_scoped_tokens_json(&scoped_json)
            .map_err(|e| format!("failed to parse ARTIFACTS_SCOPED_TOKENS_JSON: {e}"))?;
    }

    if let Some(trimmed) = EnvKey::ArtifactsOidcSigningSecret.get_non_empty() {
        let audience = EnvKey::ArtifactsOidcAudience.get();
        let allowed_owners = EnvKey::ArtifactsOidcAllowedOwners.get_csv_list();
        let jwks_url = EnvKey::ArtifactsOidcJwksUrl.get();
        let token_ttl_secs = EnvKey::ArtifactsOidcTokenTtlSecs.get_u64();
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

    if !auth.has_any_tokens() {
        return Err(
            "refusing to start without ARTIFACTS_ADMIN_TOKENS / ARTIFACTS_UPLOAD_TOKENS / ARTIFACTS_DOWNLOAD_TOKENS / ARTIFACTS_SCOPED_TOKENS_JSON / ARTIFACTS_OIDC_SIGNING_SECRET"
                .into(),
        );
    }

    let store: Arc<dyn ObjectStore> = {
        let endpoint = EnvKey::R2Endpoint
            .get()
            .or_else(|| {
                EnvKey::CloudflareAccountId
                    .get()
                    .map(|id| format!("https://{id}.r2.cloudflarestorage.com"))
            })
            .ok_or("R2_ENDPOINT or CLOUDFLARE_ACCOUNT_ID must be set")?;
        let bucket = EnvKey::R2Bucket.get_or("forge-ci-artifacts");
        let access_key_id = EnvKey::R2AccessKeyId.get_required()?;
        let secret_access_key = EnvKey::R2SecretAccessKey.get_required()?;
        let region = EnvKey::R2Region.get_or("auto");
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
