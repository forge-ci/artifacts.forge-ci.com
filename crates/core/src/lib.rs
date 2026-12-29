pub mod auth;
pub mod env;
pub mod janitor;
pub mod memory_store;
pub mod normalized_path;
pub mod oidc;
pub mod protocol;
pub mod r2;
pub mod spool;
pub mod telemetry;

pub use auth::{AuthConfig, AuthPrincipal, Role, ScopedTokenConfig};
pub use env::EnvKey;
pub use janitor::{run_janitor_sweep, JanitorConfig, JanitorReport};
pub use normalized_path::NormalizedPath;
pub use oidc::{
    mint_scoped_token, verify_scoped_token, JwkKey, JwksDocument, OidcConfig, OidcError,
    OidcExchange, OidcExchangeResponse, DEFAULT_GITHUB_OIDC_ISSUER, DEFAULT_GITHUB_OIDC_JWKS_URL,
    DEFAULT_OIDC_AUDIENCE, DEFAULT_OIDC_TOKEN_TTL_SECS,
};
pub use protocol::{
    validate_artifact_key, validate_artifact_prefix, validate_sha256_hex, ArtifactPhase, ByteRange,
    DeletePrefixResponse, DirectR2AbortRequest, DirectR2AbortResponse, DirectR2CompleteRequest,
    DirectR2CompletedPart, DirectR2InitRequest, DirectR2InitResponse, DirectR2PartUrl,
    LeaseResponse, RegisterRequest, RegisterResponse, SweepRequest, UploadChunkResponse,
    UploadCompleteResponse, UploadInitRequest,
};
pub use r2::{
    MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, R2Config, R2ObjectStore,
    StoreError,
};
pub use spool::{
    ArtifactEntry, ArtifactMetricsSnapshot, ArtifactRegistry, ChunkUploadParams, ChunkedWriter,
    RegistryConfig, ResolveOutcome, SpoolByteStream, SpoolError, SpoolLeaseGuard, UploadProgress,
    UploadSessionGuard, DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS, DEFAULT_MAX_GLOBAL_R2_PARTS,
    DEFAULT_MAX_TERMINAL_ENTRIES, DEFAULT_TERMINAL_METADATA_RETENTION_SECS,
};
pub use telemetry::{
    compute_service_alerts, evaluate_alerts, read_process_rss_bytes, statvfs_disk_usage,
    AdminSummaryResponse, CountersSnapshot, DiskUsage, JanitorSnapshot, ServiceAlert, ServiceStats,
    DEFAULT_RSS_WARN_BYTES, SPOOL_DISK_CRITICAL_THRESHOLD_PCT, SPOOL_DISK_HIGH_THRESHOLD_PCT,
};
