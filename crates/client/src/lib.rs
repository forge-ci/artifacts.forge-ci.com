pub mod chunked;
pub mod client;
pub mod daemon;

pub use chunked::{
    build_chunk_plan, upload_file_chunked, ChunkedUploadError, ChunkedUploadOptions,
    ChunkedUploadRequest, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT_CHUNKS,
    DEFAULT_UPLOAD_CHUNK_SIZE,
};
pub use client::{
    extract_tar_atomic, pack_paths_to_tar, pack_paths_to_tar_with_compression,
    should_compress_paths, unpack_tar_strict, ArtifactClient, ClientError, CompressionMode,
    FetchOptions, FetchResult, HandoffOutcome, DEFAULT_ZSTD_LEVEL, MAX_ZSTD_LEVEL, MIN_ZSTD_LEVEL,
    ZSTD_MAGIC,
};
pub use daemon::{
    build_daemon_router, build_peer_router, CachedBlob, DaemonConfig, DaemonState, HandoffRequest,
    HandoffResponse, JobRecord, JobStatus, UploadPriority, DEFAULT_LOCAL_CACHE_MAX_BYTES,
    DEFAULT_LOCAL_CACHE_TTL_SECS, PEER_HOP_HEADER,
};
