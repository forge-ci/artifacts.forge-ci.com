pub mod chunked;
pub mod client;
pub mod daemon;
#[cfg(any(test, feature = "piece-observer"))]
pub mod observer;

pub use chunked::{
    build_chunk_plan, upload_file_chunked, upload_file_with_mode, ChunkedUploadError,
    ChunkedUploadOptions, ChunkedUploadRequest, UploadMode, UploadOutcome,
    DEFAULT_DIRECT_R2_MIN_BYTES, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT_CHUNKS,
    DEFAULT_UPLOAD_CHUNK_SIZE,
};
pub use client::{
    extract_tar_atomic, pack_paths_to_tar, pack_paths_to_tar_with_compression,
    should_compress_paths, unpack_tar_strict, ArtifactClient, ClientError, CompressionMode,
    FetchOptions, FetchResult, HandoffOutcome, DEFAULT_CONTROL_PLANE_TIMEOUT,
    DEFAULT_HTTP_READ_TIMEOUT, DEFAULT_LOCAL_PROBE_TIMEOUT, DEFAULT_R2_GET_INITIAL_BACKOFF,
    DEFAULT_R2_GET_MAX_ATTEMPTS, DEFAULT_R2_GET_MAX_BACKOFF, DEFAULT_TCP_KEEPALIVE,
    DEFAULT_ZSTD_LEVEL, MAX_ZSTD_LEVEL, MIN_ZSTD_LEVEL, ZSTD_MAGIC,
};
pub use daemon::{
    build_daemon_router, build_peer_router, CachedBlob, DaemonConfig, DaemonErrorResponse,
    DaemonHealthzResponse, DaemonMetrics, DaemonState, HandoffRequest, HandoffResponse, JobRecord,
    JobStatus, ReadThroughRequest, UploadPriority, DEFAULT_DAEMON_READ_TIMEOUT,
    DEFAULT_DAEMON_TCP_KEEPALIVE, DEFAULT_LOCAL_CACHE_MAX_BYTES, DEFAULT_LOCAL_CACHE_TTL_SECS,
    DEFAULT_MAX_RETAINED_TERMINAL_JOBS, DEFAULT_PEER_HEADER_TIMEOUT,
    DEFAULT_STREAM_HANDOFF_FRAME_TIMEOUT, DEFAULT_TERMINAL_JOB_RETENTION_SECS, PEER_HOP_HEADER,
};
pub use forge_artifacts_core::DeletePrefixResponse;
