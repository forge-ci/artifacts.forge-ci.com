pub mod auth;
pub mod janitor;
pub mod memory_store;
pub mod oidc;
pub mod protocol;
pub mod r2;
pub mod spool;
pub mod telemetry;

pub use auth::{AuthConfig, AuthPrincipal, Role, ScopedTokenConfig};
pub use janitor::{run_janitor_sweep, JanitorConfig, JanitorReport};
pub use oidc::{
    mint_scoped_token, verify_scoped_token, JwkKey, JwksDocument, OidcConfig, OidcError,
    OidcExchange, OidcExchangeResponse, DEFAULT_GITHUB_OIDC_ISSUER, DEFAULT_GITHUB_OIDC_JWKS_URL,
    DEFAULT_OIDC_AUDIENCE, DEFAULT_OIDC_TOKEN_TTL_SECS,
};
pub use protocol::{
    validate_artifact_key, validate_sha256_hex, ArtifactPhase, ByteRange, DirectR2CompleteRequest,
    DirectR2CompletedPart, DirectR2InitRequest, DirectR2InitResponse, DirectR2PartUrl,
    LeaseResponse, RegisterRequest, RegisterResponse, SweepRequest, UploadChunkResponse,
    UploadCompleteResponse,
};
pub use r2::{
    MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, R2Config, R2ObjectStore,
    StoreError,
};
pub use spool::{
    ArtifactEntry, ArtifactMetricsSnapshot, ArtifactRegistry, ChunkUploadParams, ChunkedWriter,
    RegistryConfig, ResolveOutcome, SpoolByteStream, SpoolError, SpoolLeaseGuard, UploadProgress,
    UploadSessionGuard,
};
pub use telemetry::{
    compute_service_alerts, statvfs_disk_usage, AdminSummaryResponse, CountersSnapshot, DiskUsage,
    JanitorSnapshot, ServiceAlert, ServiceStats, SPOOL_DISK_CRITICAL_THRESHOLD_PCT,
    SPOOL_DISK_HIGH_THRESHOLD_PCT,
};
