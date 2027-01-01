use std::env;
use std::path::PathBuf;

/// Typed registry of all environment variables read by `artifacts.forge-ci.com`
/// server and `forge-artifact` client/daemon. Mirrors `docs/env.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvKey {
    AbandonedUploadSecs,
    ArtifactsAdminToken,
    ArtifactsAdminTokens,
    ArtifactsDownloadToken,
    ArtifactsDownloadTokens,
    ArtifactsOidcAllowedOwners,
    ArtifactsOidcAudience,
    ArtifactsOidcJwksUrl,
    ArtifactsOidcSigningSecret,
    ArtifactsOidcTokenTtlSecs,
    ArtifactsScopedTokensJson,
    ArtifactsUploadToken,
    ArtifactsUploadTokens,
    CloudflareAccountId,
    DefaultTtlSecs,
    DirectR2MinBytes,
    DirectR2SessionTimeoutSecs,
    FailedRetentionSecs,
    FallbackR2TtlSecs,
    ForgeArtifactAdminToken,
    ForgeArtifactAllowPathHandoff,
    ForgeArtifactCacheUrl,
    ForgeArtifactChunkSizeBytes,
    ForgeArtifactCommitTimeoutSecs,
    ForgeArtifactCompress,
    ForgeArtifactCompressLevel,
    ForgeArtifactDaemonBind,
    ForgeArtifactDaemonUrl,
    ForgeArtifactDirectR2MinBytes,
    ForgeArtifactDownloadToken,
    ForgeArtifactLocalCacheMaxBytes,
    ForgeArtifactLocalCacheTtlSecs,
    ForgeArtifactMaxConcurrent,
    ForgeArtifactMaxInFlightChunks,
    ForgeArtifactMaxSpoolBytes,
    ForgeArtifactNoWaitCommit,
    ForgeArtifactPeerBind,
    ForgeArtifactPeerUrl,
    ForgeArtifactSpoolDir,
    ForgeArtifactUploaderUrl,
    ForgeArtifactUploadToken,
    ForgeArtifactUploadTokenFile,
    JanitorR2IntervalSecs,
    JanitorSpoolIntervalSecs,
    LeaseReservationTtlSecs,
    MaxArtifactBytes,
    MaxGlobalR2Parts,
    MaxR2Bytes,
    MaxSpoolBytes,
    MaxTerminalEntries,
    MaxTtlSecs,
    MultipartAbortAgeSecs,
    PendingTimeoutSecs,
    Port,
    PresignTtlSecs,
    R2AccessKeyId,
    R2Bucket,
    R2CommitRetries,
    R2Endpoint,
    R2MaxConcurrentParts,
    R2MultipartPartSize,
    R2Region,
    R2SecretAccessKey,
    ReaderStallTimeoutSecs,
    RssWarnBytes,
    SpoolDir,
    TerminalMetadataRetentionSecs,
    UploadStallTimeoutSecs,
}

impl EnvKey {
    pub const ALL: &'static [Self] = &[
        Self::AbandonedUploadSecs,
        Self::ArtifactsAdminToken,
        Self::ArtifactsAdminTokens,
        Self::ArtifactsDownloadToken,
        Self::ArtifactsDownloadTokens,
        Self::ArtifactsOidcAllowedOwners,
        Self::ArtifactsOidcAudience,
        Self::ArtifactsOidcJwksUrl,
        Self::ArtifactsOidcSigningSecret,
        Self::ArtifactsOidcTokenTtlSecs,
        Self::ArtifactsScopedTokensJson,
        Self::ArtifactsUploadToken,
        Self::ArtifactsUploadTokens,
        Self::CloudflareAccountId,
        Self::DefaultTtlSecs,
        Self::DirectR2MinBytes,
        Self::DirectR2SessionTimeoutSecs,
        Self::FailedRetentionSecs,
        Self::FallbackR2TtlSecs,
        Self::ForgeArtifactAdminToken,
        Self::ForgeArtifactAllowPathHandoff,
        Self::ForgeArtifactCacheUrl,
        Self::ForgeArtifactChunkSizeBytes,
        Self::ForgeArtifactCommitTimeoutSecs,
        Self::ForgeArtifactCompress,
        Self::ForgeArtifactCompressLevel,
        Self::ForgeArtifactDaemonBind,
        Self::ForgeArtifactDaemonUrl,
        Self::ForgeArtifactDirectR2MinBytes,
        Self::ForgeArtifactDownloadToken,
        Self::ForgeArtifactLocalCacheMaxBytes,
        Self::ForgeArtifactLocalCacheTtlSecs,
        Self::ForgeArtifactMaxConcurrent,
        Self::ForgeArtifactMaxInFlightChunks,
        Self::ForgeArtifactMaxSpoolBytes,
        Self::ForgeArtifactNoWaitCommit,
        Self::ForgeArtifactPeerBind,
        Self::ForgeArtifactPeerUrl,
        Self::ForgeArtifactSpoolDir,
        Self::ForgeArtifactUploaderUrl,
        Self::ForgeArtifactUploadToken,
        Self::ForgeArtifactUploadTokenFile,
        Self::JanitorR2IntervalSecs,
        Self::JanitorSpoolIntervalSecs,
        Self::LeaseReservationTtlSecs,
        Self::MaxArtifactBytes,
        Self::MaxGlobalR2Parts,
        Self::MaxR2Bytes,
        Self::MaxSpoolBytes,
        Self::MaxTerminalEntries,
        Self::MaxTtlSecs,
        Self::MultipartAbortAgeSecs,
        Self::PendingTimeoutSecs,
        Self::Port,
        Self::PresignTtlSecs,
        Self::R2AccessKeyId,
        Self::R2Bucket,
        Self::R2CommitRetries,
        Self::R2Endpoint,
        Self::R2MaxConcurrentParts,
        Self::R2MultipartPartSize,
        Self::R2Region,
        Self::R2SecretAccessKey,
        Self::ReaderStallTimeoutSecs,
        Self::RssWarnBytes,
        Self::SpoolDir,
        Self::TerminalMetadataRetentionSecs,
        Self::UploadStallTimeoutSecs,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::AbandonedUploadSecs => "ABANDONED_UPLOAD_SECS",
            Self::ArtifactsAdminToken => "ARTIFACTS_ADMIN_TOKEN",
            Self::ArtifactsAdminTokens => "ARTIFACTS_ADMIN_TOKENS",
            Self::ArtifactsDownloadToken => "ARTIFACTS_DOWNLOAD_TOKEN",
            Self::ArtifactsDownloadTokens => "ARTIFACTS_DOWNLOAD_TOKENS",
            Self::ArtifactsOidcAllowedOwners => "ARTIFACTS_OIDC_ALLOWED_OWNERS",
            Self::ArtifactsOidcAudience => "ARTIFACTS_OIDC_AUDIENCE",
            Self::ArtifactsOidcJwksUrl => "ARTIFACTS_OIDC_JWKS_URL",
            Self::ArtifactsOidcSigningSecret => "ARTIFACTS_OIDC_SIGNING_SECRET",
            Self::ArtifactsOidcTokenTtlSecs => "ARTIFACTS_OIDC_TOKEN_TTL_SECS",
            Self::ArtifactsScopedTokensJson => "ARTIFACTS_SCOPED_TOKENS_JSON",
            Self::ArtifactsUploadToken => "ARTIFACTS_UPLOAD_TOKEN",
            Self::ArtifactsUploadTokens => "ARTIFACTS_UPLOAD_TOKENS",
            Self::CloudflareAccountId => "CLOUDFLARE_ACCOUNT_ID",
            Self::DefaultTtlSecs => "DEFAULT_TTL_SECS",
            Self::DirectR2MinBytes => "DIRECT_R2_MIN_BYTES",
            Self::DirectR2SessionTimeoutSecs => "DIRECT_R2_SESSION_TIMEOUT_SECS",
            Self::FailedRetentionSecs => "FAILED_RETENTION_SECS",
            Self::FallbackR2TtlSecs => "FALLBACK_R2_TTL_SECS",
            Self::ForgeArtifactAdminToken => "FORGE_ARTIFACT_ADMIN_TOKEN",
            Self::ForgeArtifactAllowPathHandoff => "FORGE_ARTIFACT_ALLOW_PATH_HANDOFF",
            Self::ForgeArtifactCacheUrl => "FORGE_ARTIFACT_CACHE_URL",
            Self::ForgeArtifactChunkSizeBytes => "FORGE_ARTIFACT_CHUNK_SIZE_BYTES",
            Self::ForgeArtifactCommitTimeoutSecs => "FORGE_ARTIFACT_COMMIT_TIMEOUT_SECS",
            Self::ForgeArtifactCompress => "FORGE_ARTIFACT_COMPRESS",
            Self::ForgeArtifactCompressLevel => "FORGE_ARTIFACT_COMPRESS_LEVEL",
            Self::ForgeArtifactDaemonBind => "FORGE_ARTIFACT_DAEMON_BIND",
            Self::ForgeArtifactDaemonUrl => "FORGE_ARTIFACT_DAEMON_URL",
            Self::ForgeArtifactDirectR2MinBytes => "FORGE_ARTIFACT_DIRECT_R2_MIN_BYTES",
            Self::ForgeArtifactDownloadToken => "FORGE_ARTIFACT_DOWNLOAD_TOKEN",
            Self::ForgeArtifactLocalCacheMaxBytes => "FORGE_ARTIFACT_LOCAL_CACHE_MAX_BYTES",
            Self::ForgeArtifactLocalCacheTtlSecs => "FORGE_ARTIFACT_LOCAL_CACHE_TTL_SECS",
            Self::ForgeArtifactMaxConcurrent => "FORGE_ARTIFACT_MAX_CONCURRENT",
            Self::ForgeArtifactMaxInFlightChunks => "FORGE_ARTIFACT_MAX_IN_FLIGHT_CHUNKS",
            Self::ForgeArtifactMaxSpoolBytes => "FORGE_ARTIFACT_MAX_SPOOL_BYTES",
            Self::ForgeArtifactNoWaitCommit => "FORGE_ARTIFACT_NO_WAIT_COMMIT",
            Self::ForgeArtifactPeerBind => "FORGE_ARTIFACT_PEER_BIND",
            Self::ForgeArtifactPeerUrl => "FORGE_ARTIFACT_PEER_URL",
            Self::ForgeArtifactSpoolDir => "FORGE_ARTIFACT_SPOOL_DIR",
            Self::ForgeArtifactUploaderUrl => "FORGE_ARTIFACT_UPLOADER_URL",
            Self::ForgeArtifactUploadToken => "FORGE_ARTIFACT_UPLOAD_TOKEN",
            Self::ForgeArtifactUploadTokenFile => "FORGE_ARTIFACT_UPLOAD_TOKEN_FILE",
            Self::JanitorR2IntervalSecs => "JANITOR_R2_INTERVAL_SECS",
            Self::JanitorSpoolIntervalSecs => "JANITOR_SPOOL_INTERVAL_SECS",
            Self::LeaseReservationTtlSecs => "LEASE_RESERVATION_TTL_SECS",
            Self::MaxArtifactBytes => "MAX_ARTIFACT_BYTES",
            Self::MaxGlobalR2Parts => "MAX_GLOBAL_R2_PARTS",
            Self::MaxR2Bytes => "MAX_R2_BYTES",
            Self::MaxSpoolBytes => "MAX_SPOOL_BYTES",
            Self::MaxTerminalEntries => "MAX_TERMINAL_ENTRIES",
            Self::MaxTtlSecs => "MAX_TTL_SECS",
            Self::MultipartAbortAgeSecs => "MULTIPART_ABORT_AGE_SECS",
            Self::PendingTimeoutSecs => "PENDING_TIMEOUT_SECS",
            Self::Port => "PORT",
            Self::PresignTtlSecs => "PRESIGN_TTL_SECS",
            Self::R2AccessKeyId => "R2_ACCESS_KEY_ID",
            Self::R2Bucket => "R2_BUCKET",
            Self::R2CommitRetries => "R2_COMMIT_RETRIES",
            Self::R2Endpoint => "R2_ENDPOINT",
            Self::R2MaxConcurrentParts => "R2_MAX_CONCURRENT_PARTS",
            Self::R2MultipartPartSize => "R2_MULTIPART_PART_SIZE",
            Self::R2Region => "R2_REGION",
            Self::R2SecretAccessKey => "R2_SECRET_ACCESS_KEY",
            Self::ReaderStallTimeoutSecs => "READER_STALL_TIMEOUT_SECS",
            Self::RssWarnBytes => "RSS_WARN_BYTES",
            Self::SpoolDir => "SPOOL_DIR",
            Self::TerminalMetadataRetentionSecs => "TERMINAL_METADATA_RETENTION_SECS",
            Self::UploadStallTimeoutSecs => "UPLOAD_STALL_TIMEOUT_SECS",
        }
    }

    pub fn get(self) -> Option<String> {
        env::var(self.name()).ok()
    }

    pub fn get_non_empty(self) -> Option<String> {
        self.get()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    }

    pub fn get_required(self) -> Result<String, String> {
        env::var(self.name()).map_err(|_| format!("{} must be set", self.name()))
    }

    pub fn get_or(self, default: &str) -> String {
        self.get().unwrap_or_else(|| default.to_string())
    }

    pub fn get_path_or(self, default: &str) -> PathBuf {
        PathBuf::from(self.get_or(default))
    }

    pub fn get_u64(self) -> Option<u64> {
        self.get().and_then(|v| v.parse::<u64>().ok())
    }

    pub fn get_u64_or(self, default: u64) -> u64 {
        self.get_u64().unwrap_or(default)
    }

    pub fn get_csv_list(self) -> Vec<String> {
        self.get()
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn get_csv_pair(primary: Self, fallback: Self) -> Option<String> {
        let mut parts = Vec::new();
        for key in [primary, fallback] {
            if let Some(trimmed) = key.get_non_empty() {
                parts.push(trimmed);
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(","))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use serde::Deserialize;

    use super::EnvKey;

    #[derive(Deserialize)]
    struct EnvRegistryFile {
        keys: Vec<EnvRegistryEntry>,
    }

    #[derive(Deserialize)]
    struct EnvRegistryEntry {
        name: String,
    }

    #[test]
    fn env_key_matches_docs_env_json() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let registry_path = manifest_dir.join("../../docs/env.json");
        let raw = std::fs::read_to_string(&registry_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", registry_path.display()));
        let doc: EnvRegistryFile = serde_json::from_str(&raw).expect("valid docs/env.json");

        let json_names: BTreeSet<String> = doc.keys.into_iter().map(|k| k.name).collect();
        let enum_names: BTreeSet<String> =
            EnvKey::ALL.iter().map(|k| k.name().to_string()).collect();

        assert_eq!(
            enum_names.len(),
            EnvKey::ALL.len(),
            "EnvKey::ALL contains duplicate names"
        );
        assert_eq!(
            enum_names, json_names,
            "EnvKey variants must match docs/env.json keys 1:1"
        );
    }
}
