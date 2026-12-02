pub mod chunked;
pub mod client;
pub mod daemon;

pub use chunked::{
    build_chunk_plan, upload_file_chunked, ChunkedUploadError, ChunkedUploadOptions,
    ChunkedUploadRequest, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT_CHUNKS,
    DEFAULT_UPLOAD_CHUNK_SIZE,
};
pub use client::{
    extract_tar_atomic, pack_paths_to_tar, unpack_tar_strict, ArtifactClient, ClientError,
    FetchOptions, FetchResult, HandoffOutcome,
};
pub use daemon::{
    build_daemon_router, build_peer_router, CachedBlob, DaemonConfig, DaemonState, HandoffRequest,
    HandoffResponse, JobRecord, JobStatus, UploadPriority, DEFAULT_LOCAL_CACHE_MAX_BYTES,
    DEFAULT_LOCAL_CACHE_TTL_SECS, PEER_HOP_HEADER,
};
