pub mod auth;
pub mod janitor;
pub mod memory_store;
pub mod protocol;
pub mod r2;
pub mod spool;

pub use auth::{AuthConfig, Role};
pub use janitor::{run_janitor_sweep, JanitorConfig, JanitorReport};
pub use protocol::{
    validate_artifact_key, validate_sha256_hex, ArtifactPhase, ByteRange, LeaseResponse,
    RegisterRequest, RegisterResponse, SweepRequest, UploadCompleteResponse,
};
pub use r2::{
    MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, R2Config, R2ObjectStore,
    StoreError,
};
pub use spool::{
    ArtifactEntry, ArtifactMetricsSnapshot, ArtifactRegistry, RegistryConfig, ResolveOutcome,
    SpoolByteStream, SpoolError, SpoolLeaseGuard, UploadProgress, UploadSessionGuard,
};
