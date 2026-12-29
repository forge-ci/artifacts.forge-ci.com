use std::fmt;
use std::io::SeekFrom;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use forge_artifacts_core::{
    ArtifactPhase, DirectR2AbortRequest, DirectR2CompleteRequest, DirectR2CompletedPart,
    DirectR2InitRequest, DirectR2InitResponse, DirectR2PartUrl, NormalizedPath, RegisterRequest,
    RegisterResponse, UploadChunkResponse, UploadCompleteResponse,
};
use reqwest::{header, Client, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};

/// Default first HTTP chunk size (512 KiB) so byte 0 crosses Render/Cloudflare edge proxies
/// in `< 0.5s` and wakes stalled cut-through downloaders immediately.
pub const DEFAULT_FIRST_CHUNK_SIZE: usize = 512 * 1024;

/// Default steady-state per-request HTTP chunk size (8 MiB), matching Cloudflare R2's 8 MiB
/// multipart part size 1:1.
pub const DEFAULT_UPLOAD_CHUNK_SIZE: usize = 8 * 1024 * 1024;

/// Default maximum concurrent in-flight chunk uploads after chunk 0 succeeds.
pub const DEFAULT_MAX_IN_FLIGHT_CHUNKS: usize = 3;

/// Default minimum artifact size in bytes (8 MiB) to attempt hybrid direct-to-R2 presigned
/// multipart upload before falling back to pipelined chunked relay.
pub const DEFAULT_DIRECT_R2_MIN_BYTES: u64 = 8 * 1024 * 1024;

/// Maximum number of times one `upload_file_with_mode` call restarts a lost direct-to-R2
/// session (new `init` with a fresh R2 UploadId, every part re-sent) before giving up.
pub const MAX_DIRECT_R2_SESSION_RESTARTS: usize = 3;

/// Telemetry indicator for which upload transport completed an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadMode {
    DirectR2,
    RelayChunked,
}

impl UploadMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectR2 => "direct_r2",
            Self::RelayChunked => "relay_chunked",
        }
    }
}

impl fmt::Display for UploadMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Completed upload response enriched with transport telemetry (`direct_r2` vs `relay_chunked`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadOutcome {
    #[serde(flatten)]
    pub response: UploadCompleteResponse,
    pub mode: UploadMode,
}

#[derive(Debug, Clone)]
pub struct ChunkedUploadOptions {
    /// Size of chunk 0 (default 512 KiB) for fast first-byte delivery to stalled readers.
    pub first_chunk_size: usize,
    /// Size of steady-state chunks after chunk 0 (default 8 MiB).
    pub chunk_size: usize,
    /// Maximum number of concurrent in-flight chunk/part uploads (default 3).
    /// Automatically degrades to 1 on chunked relay if a legacy server returns `409 offset_mismatch`.
    pub max_in_flight_chunks: usize,
    /// Minimum artifact size in bytes to attempt `POST /v1/direct-r2/init/{key}` presigned
    /// multipart upload directly to R2 (default 8 MiB; `0` disables direct-to-R2).
    pub direct_r2_min_bytes: u64,
    pub max_chunk_retries: usize,
    pub initial_chunk_backoff: Duration,
    pub max_complete_retries: usize,
    pub test_chunk_delay: Option<Duration>,
}

impl Default for ChunkedUploadOptions {
    fn default() -> Self {
        Self {
            first_chunk_size: DEFAULT_FIRST_CHUNK_SIZE,
            chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
            max_in_flight_chunks: DEFAULT_MAX_IN_FLIGHT_CHUNKS,
            direct_r2_min_bytes: DEFAULT_DIRECT_R2_MIN_BYTES,
            max_chunk_retries: 5,
            initial_chunk_backoff: Duration::from_secs(1),
            max_complete_retries: 5,
            test_chunk_delay: None,
        }
    }
}

pub struct ChunkedUploadRequest<'a> {
    pub base_url: &'a str,
    pub token: Option<&'a str>,
    pub key: &'a str,
    pub file_path: &'a Path,
    pub size_bytes: u64,
    pub sha256: &'a str,
    pub content_type: &'a str,
    pub ttl_secs: Option<u64>,
    pub existing_upload_id: Option<&'a str>,
}

#[derive(Debug)]
pub enum ChunkedUploadError {
    /// Session-level retryable error (e.g. 404/410 after server restart, or exhausted transient chunk retries).
    Retryable {
        status: Option<u16>,
        message: String,
    },
    /// Non-retryable error (e.g. 401/403/413/422, validation failure, local I/O error).
    Fatal {
        status: Option<u16>,
        message: String,
    },
    /// The direct-to-R2 multipart session is gone: R2 answered `NoSuchUpload` (404) or rejected
    /// an expired presigned part URL (403). Parts already sent belong to a dead UploadId, so the
    /// upload must be restarted from scratch with a fresh session. Retryable.
    SessionLost {
        status: Option<u16>,
        message: String,
    },
}

impl ChunkedUploadError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Retryable { .. } | Self::SessionLost { .. })
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Retryable { status, .. }
            | Self::Fatal { status, .. }
            | Self::SessionLost { status, .. } => *status,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Retryable { message, .. }
            | Self::Fatal { message, .. }
            | Self::SessionLost { message, .. } => message,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OffsetMismatchErrorBody {
    #[serde(default)]
    expected_offset: Option<u64>,
}

/// Build the adaptive `(offset, len)` chunk plan:
/// - Chunk 0 uses `min(first_chunk_size, chunk_size)` (default 512 KiB).
/// - Remaining chunks use `chunk_size` (default 8 MiB).
/// - 0-byte artifacts produce a single `(0, 0)` chunk.
pub fn build_chunk_plan(
    total_size: u64,
    first_chunk_size: usize,
    chunk_size: usize,
) -> Vec<(u64, usize)> {
    if total_size == 0 {
        return vec![(0, 0)];
    }
    let steady = chunk_size.max(1);
    let first = first_chunk_size.min(steady).max(1);

    let mut plan = Vec::new();
    let first_len = total_size.min(first as u64) as usize;
    plan.push((0, first_len));

    let mut offset = first_len as u64;
    while offset < total_size {
        let len = (total_size - offset).min(steady as u64) as usize;
        plan.push((offset, len));
        offset += len as u64;
    }
    plan
}

async fn read_slice_from_file(
    file_path: &Path,
    offset: u64,
    len: usize,
) -> Result<Bytes, ChunkedUploadError> {
    if len == 0 {
        return Ok(Bytes::new());
    }
    let mut file = File::open(file_path)
        .await
        .map_err(|e| ChunkedUploadError::Fatal {
            status: None,
            message: format!("cannot open artifact file {}: {e}", file_path.display()),
        })?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(|e| ChunkedUploadError::Fatal {
                status: None,
                message: format!("failed seeking artifact to {offset}: {e}"),
            })?;
    }
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        let n = file
            .read(&mut buf[filled..])
            .await
            .map_err(|e| ChunkedUploadError::Fatal {
                status: None,
                message: format!("failed reading artifact at offset {offset}: {e}"),
            })?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(Bytes::from(buf))
}

fn is_non_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
            | StatusCode::PAYLOAD_TOO_LARGE
            | StatusCode::UNPROCESSABLE_ENTITY
    )
}

#[derive(Clone)]
struct ChunkSenderContext {
    http: Client,
    chunk_url: String,
    token: Option<String>,
    clean_key: String,
    upload_id: String,
    file_path: NormalizedPath,
    size_bytes: u64,
    sha256: String,
    content_type: String,
    ttl_secs: Option<u64>,
    max_chunk_retries: usize,
    initial_chunk_backoff: Duration,
    test_chunk_delay: Option<Duration>,
}

enum ChunkSendOutcome {
    Uploaded { written_bytes: u64 },
    OffsetMismatch { expected_offset: u64 },
}

async fn send_single_chunk_with_retries(
    ctx: &ChunkSenderContext,
    offset: u64,
    len: usize,
) -> Result<ChunkSendOutcome, ChunkedUploadError> {
    let chunk_bytes = read_slice_from_file(&ctx.file_path, offset, len).await?;
    if let Some(delay) = ctx.test_chunk_delay {
        tokio::time::sleep(delay).await;
    }

    let mut chunk_backoff = ctx.initial_chunk_backoff;
    let mut chunk_attempt = 0usize;

    loop {
        let mut r = ctx
            .http
            .post(&ctx.chunk_url)
            .timeout(Duration::from_secs(120))
            .header("content-type", &ctx.content_type)
            .header("x-upload-id", &ctx.upload_id)
            .header("x-upload-offset", offset.to_string())
            .header("x-artifact-size", ctx.size_bytes.to_string())
            .header("x-artifact-sha256", &ctx.sha256)
            .body(chunk_bytes.clone());
        if let Some(tok) = ctx.token.as_deref().filter(|t| !t.is_empty()) {
            r = r.bearer_auth(tok);
        }
        if let Some(ttl) = ctx.ttl_secs {
            r = r.header("x-artifact-ttl-secs", ttl.to_string());
        }

        match r.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let parsed = resp.json::<UploadChunkResponse>().await.map_err(|e| {
                        ChunkedUploadError::Retryable {
                            status: Some(status.as_u16()),
                            message: format!("invalid upload-chunk JSON: {e}"),
                        }
                    })?;
                    return Ok(ChunkSendOutcome::Uploaded {
                        written_bytes: parsed.written_bytes,
                    });
                }

                let body = resp.text().await.unwrap_or_default();
                let st_u16 = status.as_u16();

                // 404 / 410 -> server restarted or session failed; bail immediately so outer retry re-registers!
                if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("upload-chunk HTTP {status}: {body}"),
                    });
                }

                // 409 Conflict -> report expected_offset so caller can re-sync / degrade to sequential!
                if status == StatusCode::CONFLICT {
                    if let Ok(err_body) = serde_json::from_str::<OffsetMismatchErrorBody>(&body) {
                        if let Some(expected) = err_body.expected_offset {
                            if expected <= ctx.size_bytes {
                                return Ok(ChunkSendOutcome::OffsetMismatch {
                                    expected_offset: expected,
                                });
                            }
                        }
                    }
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("upload-chunk HTTP {status}: {body}"),
                    });
                }

                // Interrupted chunk stream (`400 upload_interrupted`) is transient and retryable per chunk.
                let transient_400 =
                    status == StatusCode::BAD_REQUEST && body.contains("upload_interrupted");
                if is_non_retryable_status(status) && !transient_400 {
                    return Err(ChunkedUploadError::Fatal {
                        status: Some(st_u16),
                        message: format!("upload-chunk HTTP {status}: {body}"),
                    });
                }

                if chunk_attempt >= ctx.max_chunk_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!(
                            "upload-chunk failed after {} retries at offset {offset}: HTTP {status}: {body}",
                            ctx.max_chunk_retries
                        ),
                    });
                }
                chunk_attempt += 1;
                warn!(
                    key = %ctx.clean_key,
                    offset,
                    attempt = chunk_attempt,
                    status = st_u16,
                    "upload-chunk failed transiently; retrying chunk"
                );
            }
            Err(e) => {
                if chunk_attempt >= ctx.max_chunk_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: None,
                        message: format!(
                            "upload-chunk network error after {} retries at offset {offset}: {e}",
                            ctx.max_chunk_retries
                        ),
                    });
                }
                chunk_attempt += 1;
                warn!(
                    key = %ctx.clean_key,
                    offset,
                    attempt = chunk_attempt,
                    error = %e,
                    "upload-chunk network error; retrying chunk"
                );
            }
        }

        tokio::time::sleep(chunk_backoff).await;
        chunk_backoff = (chunk_backoff * 2).min(Duration::from_secs(30));
    }
}

async fn upload_remaining_sequential(
    ctx: &ChunkSenderContext,
    start_offset: u64,
    chunk_size: usize,
) -> Result<(), ChunkedUploadError> {
    let steady = chunk_size.max(1);
    let mut offset = start_offset;
    let mut resync_count = 0usize;
    let max_resyncs = ctx.max_chunk_retries.saturating_add(8);

    while offset < ctx.size_bytes {
        let len = (ctx.size_bytes - offset).min(steady as u64) as usize;
        match send_single_chunk_with_retries(ctx, offset, len).await? {
            ChunkSendOutcome::Uploaded { written_bytes } => {
                offset = written_bytes.max(offset.saturating_add(len as u64));
            }
            ChunkSendOutcome::OffsetMismatch { expected_offset } => {
                if resync_count >= max_resyncs {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(StatusCode::CONFLICT.as_u16()),
                        message: format!(
                            "upload-chunk exceeded max offset resyncs ({max_resyncs}) at offset {offset} (expected {expected_offset})"
                        ),
                    });
                }
                resync_count += 1;
                warn!(
                    key = %ctx.clean_key,
                    got_offset = offset,
                    expected_offset,
                    "re-syncing upload chunk offset after 409 offset_mismatch"
                );
                offset = expected_offset;
            }
        }
    }
    Ok(())
}

async fn send_complete_request(
    http: &Client,
    clean_base: &str,
    clean_key: &str,
    upload_id: Option<&str>,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadCompleteResponse, ChunkedUploadError> {
    let complete_url = format!("{clean_base}/v1/upload-complete/{clean_key}");
    let mut backoff = opts.initial_chunk_backoff;

    for attempt in 0..=opts.max_complete_retries {
        let mut r = http
            .post(&complete_url)
            .timeout(Duration::from_secs(300))
            .header("x-artifact-size", req.size_bytes.to_string())
            .header("x-artifact-sha256", req.sha256);
        if let Some(uid) = upload_id {
            r = r.header("x-upload-id", uid);
        }
        if let Some(tok) = req.token.filter(|t| !t.is_empty()) {
            r = r.bearer_auth(tok);
        }

        match r.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return resp.json::<UploadCompleteResponse>().await.map_err(|e| {
                        ChunkedUploadError::Retryable {
                            status: Some(status.as_u16()),
                            message: format!("failed to parse upload-complete response: {e}"),
                        }
                    });
                }
                let body = resp.text().await.unwrap_or_default();
                let st_u16 = status.as_u16();
                if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("upload-complete HTTP {status}: {body}"),
                    });
                }
                if is_non_retryable_status(status) {
                    return Err(ChunkedUploadError::Fatal {
                        status: Some(st_u16),
                        message: format!("upload-complete HTTP {status}: {body}"),
                    });
                }
                if attempt >= opts.max_complete_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("upload-complete HTTP {status}: {body}"),
                    });
                }
                warn!(
                    key = clean_key,
                    attempt = attempt + 1,
                    status = st_u16,
                    "upload-complete failed transiently; retrying"
                );
            }
            Err(e) => {
                if attempt >= opts.max_complete_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: None,
                        message: format!("upload-complete network error: {e}"),
                    });
                }
                warn!(
                    key = clean_key,
                    attempt = attempt + 1,
                    error = %e,
                    "upload-complete network error; retrying"
                );
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }

    Err(ChunkedUploadError::Retryable {
        status: None,
        message: "upload-complete retries exhausted".to_string(),
    })
}

enum DirectR2InitOutcome {
    DirectR2 {
        upload_id: String,
        r2_upload_id: String,
        parts: Vec<DirectR2PartUrl>,
    },
    FallbackRelay {
        upload_id: Option<String>,
    },
    AlreadyReady(UploadCompleteResponse),
}

async fn try_init_direct_r2(
    http: &Client,
    clean_base: &str,
    clean_key: &str,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
    restart_upload_id: Option<&str>,
) -> Result<DirectR2InitOutcome, ChunkedUploadError> {
    let init_url = format!("{clean_base}/v1/direct-r2/init/{clean_key}");
    let init_body = DirectR2InitRequest {
        size_bytes: req.size_bytes,
        sha256: Some(req.sha256.to_string()),
        content_type: Some(req.content_type.to_string()),
        ttl_secs: req.ttl_secs,
        restart_upload_id: restart_upload_id.map(str::to_string),
    };

    let mut r = http
        .post(&init_url)
        .timeout(Duration::from_secs(30))
        .json(&init_body);
    if let Some(tok) = req.token.filter(|t| !t.is_empty()) {
        r = r.bearer_auth(tok);
    }

    let resp = r.send().await.map_err(|e| ChunkedUploadError::Retryable {
        status: None,
        message: format!("direct-r2/init network error: {e}"),
    })?;
    let status = resp.status();

    if status.is_success() {
        let parsed = resp.json::<DirectR2InitResponse>().await.map_err(|e| {
            ChunkedUploadError::Retryable {
                status: Some(status.as_u16()),
                message: format!("invalid direct-r2/init response JSON: {e}"),
            }
        })?;
        return match parsed {
            DirectR2InitResponse::DirectR2 {
                upload_id,
                r2_upload_id,
                parts,
                ..
            } => {
                if parts.is_empty() {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(status.as_u16()),
                        message: "direct-r2/init returned empty parts list".to_string(),
                    });
                }
                Ok(DirectR2InitOutcome::DirectR2 {
                    upload_id,
                    r2_upload_id,
                    parts,
                })
            }
            DirectR2InitResponse::RelayChunked {
                upload_id, reason, ..
            } => {
                debug!(
                    key = clean_key,
                    reason = %reason,
                    "server selected relay_chunked; falling back to pipelined chunked relay"
                );
                Ok(DirectR2InitOutcome::FallbackRelay { upload_id })
            }
        };
    }

    // Older servers that do not expose `/v1/direct-r2/init` return 404/405/501:
    // seamlessly fall back to pipelined chunked relay.
    if matches!(
        status,
        StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
    ) {
        debug!(
            key = clean_key,
            status = status.as_u16(),
            "direct-r2/init unsupported by server; falling back to pipelined chunked relay"
        );
        return Ok(DirectR2InitOutcome::FallbackRelay { upload_id: None });
    }

    let body = resp.text().await.unwrap_or_default();
    let st_u16 = status.as_u16();
    if status == StatusCode::CONFLICT {
        if let Ok(done) = send_complete_request(http, clean_base, clean_key, None, req, opts).await
        {
            return Ok(DirectR2InitOutcome::AlreadyReady(done));
        }
        return Err(ChunkedUploadError::Retryable {
            status: Some(st_u16),
            message: format!("direct-r2/init HTTP {status}: {body}"),
        });
    }
    if is_non_retryable_status(status) {
        return Err(ChunkedUploadError::Fatal {
            status: Some(st_u16),
            message: format!("direct-r2/init HTTP {status}: {body}"),
        });
    }
    Err(ChunkedUploadError::Retryable {
        status: Some(st_u16),
        message: format!("direct-r2/init HTTP {status}: {body}"),
    })
}

#[derive(Clone)]
struct DirectR2PartContext {
    http: Client,
    file_path: NormalizedPath,
    clean_key: String,
    size_bytes: u64,
    max_chunk_retries: usize,
    initial_chunk_backoff: Duration,
    test_chunk_delay: Option<Duration>,
}

async fn upload_single_r2_part_with_retries(
    ctx: &DirectR2PartContext,
    part: DirectR2PartUrl,
) -> Result<DirectR2CompletedPart, ChunkedUploadError> {
    let end = part.offset.saturating_add(part.size);
    if part.size == 0 || end > ctx.size_bytes {
        return Err(ChunkedUploadError::Fatal {
            status: None,
            message: format!(
                "invalid direct-r2 part {} range [{}..{}) for file size {}",
                part.part_number, part.offset, end, ctx.size_bytes
            ),
        });
    }
    let part_len = usize::try_from(part.size).map_err(|_| ChunkedUploadError::Fatal {
        status: None,
        message: format!(
            "direct-r2 part {} size {} exceeds usize",
            part.part_number, part.size
        ),
    })?;
    let part_bytes = read_slice_from_file(&ctx.file_path, part.offset, part_len).await?;
    if part_bytes.len() != part_len {
        return Err(ChunkedUploadError::Fatal {
            status: None,
            message: format!(
                "short read on direct-r2 part {}: expected {} bytes, read {}",
                part.part_number,
                part_len,
                part_bytes.len()
            ),
        });
    }
    if let Some(delay) = ctx.test_chunk_delay {
        tokio::time::sleep(delay).await;
    }

    let mut backoff = ctx.initial_chunk_backoff;
    let mut attempt = 0usize;

    loop {
        // CRITICAL: ZERO Authorization header on presigned Cloudflare R2 URLs!
        let r = ctx
            .http
            .put(&part.url)
            .timeout(Duration::from_secs(300))
            .body(part_bytes.clone());

        match r.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    let etag = resp
                        .headers()
                        .get(header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string());
                    if let Some(etag) = etag {
                        return Ok(DirectR2CompletedPart {
                            part_number: part.part_number,
                            etag,
                        });
                    }
                    if attempt >= ctx.max_chunk_retries {
                        return Err(ChunkedUploadError::Retryable {
                            status: Some(status.as_u16()),
                            message: format!(
                                "direct-r2 part {} response missing ETag header",
                                part.part_number
                            ),
                        });
                    }
                    attempt += 1;
                    warn!(
                        key = %ctx.clean_key,
                        part_number = part.part_number,
                        attempt,
                        "direct-r2 part PUT succeeded without ETag; retrying part"
                    );
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    let st_u16 = status.as_u16();
                    // Expired presigned URL (403) or aborted multipart (404 NoSuchUpload): the
                    // session is dead. Bail immediately so the caller restarts the whole upload
                    // with a fresh UploadId and re-sends every part.
                    if matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND) {
                        return Err(ChunkedUploadError::SessionLost {
                            status: Some(st_u16),
                            message: format!(
                                "direct-r2 part {} HTTP {status}: {body}",
                                part.part_number
                            ),
                        });
                    }
                    if matches!(
                        status,
                        StatusCode::BAD_REQUEST | StatusCode::PAYLOAD_TOO_LARGE
                    ) {
                        return Err(ChunkedUploadError::Fatal {
                            status: Some(st_u16),
                            message: format!(
                                "direct-r2 part {} HTTP {status}: {body}",
                                part.part_number
                            ),
                        });
                    }
                    if attempt >= ctx.max_chunk_retries {
                        return Err(ChunkedUploadError::Retryable {
                            status: Some(st_u16),
                            message: format!(
                                "direct-r2 part {} failed after {} retries: HTTP {status}: {body}",
                                part.part_number, ctx.max_chunk_retries
                            ),
                        });
                    }
                    attempt += 1;
                    warn!(
                        key = %ctx.clean_key,
                        part_number = part.part_number,
                        attempt,
                        status = st_u16,
                        "direct-r2 part PUT failed transiently; retrying part"
                    );
                }
            }
            Err(e) => {
                if attempt >= ctx.max_chunk_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: None,
                        message: format!(
                            "direct-r2 part {} network error after {} retries: {e}",
                            part.part_number, ctx.max_chunk_retries
                        ),
                    });
                }
                attempt += 1;
                warn!(
                    key = %ctx.clean_key,
                    part_number = part.part_number,
                    attempt,
                    error = %e,
                    "direct-r2 part PUT network error; retrying part"
                );
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn send_direct_r2_complete(
    http: &Client,
    clean_base: &str,
    clean_key: &str,
    upload_id: &str,
    parts: Vec<DirectR2CompletedPart>,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadCompleteResponse, ChunkedUploadError> {
    let complete_url = format!("{clean_base}/v1/direct-r2/complete/{clean_key}");
    let payload = DirectR2CompleteRequest {
        upload_id: upload_id.to_string(),
        parts,
        sha256: Some(req.sha256.to_string()),
        size_bytes: Some(req.size_bytes),
    };
    let mut backoff = opts.initial_chunk_backoff;

    for attempt in 0..=opts.max_complete_retries {
        let mut r = http
            .post(&complete_url)
            .timeout(Duration::from_secs(300))
            .json(&payload);
        if let Some(tok) = req.token.filter(|t| !t.is_empty()) {
            r = r.bearer_auth(tok);
        }

        match r.send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return resp.json::<UploadCompleteResponse>().await.map_err(|e| {
                        ChunkedUploadError::Retryable {
                            status: Some(status.as_u16()),
                            message: format!("failed to parse direct-r2/complete response: {e}"),
                        }
                    });
                }
                let body = resp.text().await.unwrap_or_default();
                let st_u16 = status.as_u16();
                if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("direct-r2/complete HTTP {status}: {body}"),
                    });
                }
                if is_non_retryable_status(status) {
                    return Err(ChunkedUploadError::Fatal {
                        status: Some(st_u16),
                        message: format!("direct-r2/complete HTTP {status}: {body}"),
                    });
                }
                if attempt >= opts.max_complete_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("direct-r2/complete HTTP {status}: {body}"),
                    });
                }
                warn!(
                    key = clean_key,
                    attempt = attempt + 1,
                    status = st_u16,
                    "direct-r2/complete failed transiently; retrying"
                );
            }
            Err(e) => {
                if attempt >= opts.max_complete_retries {
                    return Err(ChunkedUploadError::Retryable {
                        status: None,
                        message: format!("direct-r2/complete network error: {e}"),
                    });
                }
                warn!(
                    key = clean_key,
                    attempt = attempt + 1,
                    error = %e,
                    "direct-r2/complete network error; retrying"
                );
            }
        }

        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }

    Err(ChunkedUploadError::Retryable {
        status: None,
        message: "direct-r2/complete retries exhausted".to_string(),
    })
}

/// Best-effort `POST /v1/direct-r2/abort/{key}`; older servers without the endpoint (404) and
/// transport errors are ignored, leaving the session to the server janitor.
async fn abort_direct_r2_session(
    http: &Client,
    clean_base: &str,
    clean_key: &str,
    upload_id: &str,
    token: Option<&str>,
) {
    let mut r = http
        .post(format!("{clean_base}/v1/direct-r2/abort/{clean_key}"))
        .timeout(Duration::from_secs(10))
        .json(&DirectR2AbortRequest {
            upload_id: upload_id.to_string(),
        });
    if let Some(tok) = token.filter(|t| !t.is_empty()) {
        r = r.bearer_auth(tok);
    }
    match r.send().await {
        Ok(resp) => debug!(
            key = clean_key,
            upload_id,
            status = resp.status().as_u16(),
            "released abandoned direct-to-R2 session"
        ),
        Err(e) => debug!(
            key = clean_key,
            upload_id,
            error = %e,
            "could not release abandoned direct-to-R2 session"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_parts_direct_r2(
    http: &Client,
    clean_base: &str,
    clean_key: &str,
    upload_id: &str,
    r2_upload_id: &str,
    parts: Vec<DirectR2PartUrl>,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadCompleteResponse, ChunkedUploadError> {
    let total_parts = parts.len();
    let max_in_flight = opts.max_in_flight_chunks.max(1);
    debug!(
        key = clean_key,
        upload_id,
        r2_upload_id,
        parts = total_parts,
        max_in_flight,
        "uploading artifact directly to presigned R2 multipart URLs"
    );

    let ctx = DirectR2PartContext {
        http: http.clone(),
        file_path: NormalizedPath::new(req.file_path),
        clean_key: clean_key.to_string(),
        size_bytes: req.size_bytes,
        max_chunk_retries: opts.max_chunk_retries,
        initial_chunk_backoff: opts.initial_chunk_backoff,
        test_chunk_delay: opts.test_chunk_delay,
    };

    let sem = Arc::new(Semaphore::new(max_in_flight));
    let mut join_set: JoinSet<Result<DirectR2CompletedPart, ChunkedUploadError>> = JoinSet::new();
    let mut parts_iter = parts.into_iter().peekable();
    let mut completed = Vec::with_capacity(total_parts);
    let mut first_error: Option<ChunkedUploadError> = None;

    while (parts_iter.peek().is_some() && first_error.is_none()) || !join_set.is_empty() {
        while first_error.is_none() && join_set.len() < max_in_flight {
            let Some(part) = parts_iter.next() else {
                break;
            };
            let permit =
                sem.clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| ChunkedUploadError::Retryable {
                        status: None,
                        message: "direct-r2 upload semaphore closed".to_string(),
                    })?;
            let task_ctx = ctx.clone();
            join_set.spawn(async move {
                let _permit = permit;
                upload_single_r2_part_with_retries(&task_ctx, part).await
            });
        }

        if let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(Ok(part_done)) => completed.push(part_done),
                Ok(Err(err)) => {
                    if first_error.is_none() {
                        first_error = Some(err);
                        join_set.abort_all();
                    }
                }
                Err(join_err) => {
                    if !join_err.is_cancelled() && first_error.is_none() {
                        first_error = Some(ChunkedUploadError::Retryable {
                            status: None,
                            message: format!("direct-r2 part task failed: {join_err}"),
                        });
                        join_set.abort_all();
                    }
                }
            }
        }
    }

    if let Some(err) = first_error {
        return Err(err);
    }

    completed.sort_by_key(|p| p.part_number);
    let resp =
        send_direct_r2_complete(http, clean_base, clean_key, upload_id, completed, req, opts)
            .await?;
    info!(
        key = clean_key,
        upload_id,
        r2_upload_id,
        parts = total_parts,
        size_bytes = req.size_bytes,
        mode = "direct_r2",
        "completed direct-to-R2 presigned multipart upload"
    );
    Ok(resp)
}

/// Upload a local file using hybrid direct-to-R2 presigned multipart when `size_bytes >=
/// opts.direct_r2_min_bytes` (default 8 MiB) and the server returns `mode == "direct_r2"`,
/// seamlessly falling back to adaptive pipelined HTTP chunks (`512 KiB` first chunk -> `8 MiB`
/// steady-state, `max_in_flight_chunks`, default 3) followed by `POST /v1/upload-complete/{key}`
/// when `mode == "relay_chunked"` or the server does not implement `/v1/direct-r2/init`.
///
/// Returns both the [`UploadCompleteResponse`] and the [`UploadMode`] (`direct_r2` or
/// `relay_chunked`) for caller telemetry.
pub async fn upload_file_with_mode(
    http: &Client,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadOutcome, ChunkedUploadError> {
    let clean_base = req.base_url.trim_end_matches('/');
    let clean_key = req.key.trim_start_matches('/');

    // 0. Hybrid Direct-to-R2 fast path for artifacts `>= direct_r2_min_bytes` (default 8 MiB).
    let mut fallback_upload_id = req
        .existing_upload_id
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string);

    if opts.direct_r2_min_bytes > 0 && req.size_bytes >= opts.direct_r2_min_bytes {
        // Verify local file is readable before creating a multipart upload in R2.
        File::open(req.file_path)
            .await
            .map_err(|e| ChunkedUploadError::Fatal {
                status: None,
                message: format!("cannot open artifact file {}: {e}", req.file_path.display()),
            })?;

        // A lost session (NoSuchUpload / expired part URL) is restarted cleanly: a new `init`
        // naming the dead session's `upload_id` makes the server abort it and hand out a fresh
        // R2 UploadId, and every part is re-sent. Parts are never resumed onto a dead UploadId.
        let mut restart_upload_id: Option<String> = None;
        let mut restarts = 0usize;
        loop {
            match try_init_direct_r2(
                http,
                clean_base,
                clean_key,
                req,
                opts,
                restart_upload_id.as_deref(),
            )
            .await?
            {
                DirectR2InitOutcome::DirectR2 {
                    upload_id,
                    r2_upload_id,
                    parts,
                } => {
                    match upload_parts_direct_r2(
                        http,
                        clean_base,
                        clean_key,
                        &upload_id,
                        &r2_upload_id,
                        parts,
                        req,
                        opts,
                    )
                    .await
                    {
                        Ok(response) => {
                            return Ok(UploadOutcome {
                                response,
                                mode: UploadMode::DirectR2,
                            });
                        }
                        Err(err @ ChunkedUploadError::SessionLost { .. })
                            if restarts < MAX_DIRECT_R2_SESSION_RESTARTS =>
                        {
                            restarts += 1;
                            warn!(
                                key = clean_key,
                                upload_id,
                                r2_upload_id,
                                restart = restarts,
                                max_restarts = MAX_DIRECT_R2_SESSION_RESTARTS,
                                error = err.message(),
                                "direct-to-R2 multipart session lost; restarting with a new UploadId and re-sending all parts"
                            );
                            restart_upload_id = Some(upload_id);
                            continue;
                        }
                        Err(err) => {
                            // Giving up on this session: release it so the next attempt's
                            // `init` starts cleanly instead of hitting 409 until it is reaped.
                            abort_direct_r2_session(
                                http, clean_base, clean_key, &upload_id, req.token,
                            )
                            .await;
                            return Err(err);
                        }
                    }
                }
                DirectR2InitOutcome::AlreadyReady(response) => {
                    return Ok(UploadOutcome {
                        response,
                        mode: UploadMode::DirectR2,
                    });
                }
                DirectR2InitOutcome::FallbackRelay { upload_id } => {
                    if let Some(uid) = upload_id.filter(|s| !s.trim().is_empty()) {
                        fallback_upload_id = Some(uid);
                    }
                    break;
                }
            }
        }
    }

    // 1. Register if `existing_upload_id` is absent.
    let (upload_id, already_ready) = match fallback_upload_id {
        Some(uid) => (uid, false),
        None => {
            let reg_url = format!("{clean_base}/v1/artifacts/register");
            let reg_body = RegisterRequest {
                key: clean_key.to_string(),
                expected_size: Some(req.size_bytes),
                expected_sha256: Some(req.sha256.to_string()),
                ttl_secs: req.ttl_secs,
                content_type: Some(req.content_type.to_string()),
            };
            let mut r = http
                .post(&reg_url)
                .timeout(Duration::from_secs(15))
                .json(&reg_body);
            if let Some(tok) = req.token.filter(|t| !t.is_empty()) {
                r = r.bearer_auth(tok);
            }
            let resp = r.send().await.map_err(|e| ChunkedUploadError::Retryable {
                status: None,
                message: format!("register network error: {e}"),
            })?;
            let status = resp.status();
            if status.is_success() {
                let reg = resp.json::<RegisterResponse>().await.map_err(|e| {
                    ChunkedUploadError::Retryable {
                        status: Some(status.as_u16()),
                        message: format!("invalid register response JSON: {e}"),
                    }
                })?;
                (reg.upload_id, reg.state == ArtifactPhase::Ready)
            } else {
                let body = resp.text().await.unwrap_or_default();
                let st_u16 = status.as_u16();
                if status == StatusCode::CONFLICT {
                    // Check if the artifact is already Ready with matching SHA-256 via idempotent complete.
                    if let Ok(done) =
                        send_complete_request(http, clean_base, clean_key, None, req, opts).await
                    {
                        return Ok(UploadOutcome {
                            response: done,
                            mode: UploadMode::RelayChunked,
                        });
                    }
                    return Err(ChunkedUploadError::Retryable {
                        status: Some(st_u16),
                        message: format!("register HTTP {status}: {body}"),
                    });
                }
                if is_non_retryable_status(status) {
                    return Err(ChunkedUploadError::Fatal {
                        status: Some(st_u16),
                        message: format!("register HTTP {status}: {body}"),
                    });
                }
                return Err(ChunkedUploadError::Retryable {
                    status: Some(st_u16),
                    message: format!("register HTTP {status}: {body}"),
                });
            }
        }
    };

    // 2. Upload adaptive chunks unless registration indicated artifact is already Ready.
    if !already_ready {
        // Verify file is readable before starting chunk transfers.
        File::open(req.file_path)
            .await
            .map_err(|e| ChunkedUploadError::Fatal {
                status: None,
                message: format!("cannot open artifact file {}: {e}", req.file_path.display()),
            })?;

        let ctx = ChunkSenderContext {
            http: http.clone(),
            chunk_url: format!("{clean_base}/v1/upload-chunk/{clean_key}"),
            token: req.token.map(|t| t.to_string()),
            clean_key: clean_key.to_string(),
            upload_id: upload_id.clone(),
            file_path: NormalizedPath::new(req.file_path),
            size_bytes: req.size_bytes,
            sha256: req.sha256.to_string(),
            content_type: req.content_type.to_string(),
            ttl_secs: req.ttl_secs,
            max_chunk_retries: opts.max_chunk_retries,
            initial_chunk_backoff: opts.initial_chunk_backoff,
            test_chunk_delay: opts.test_chunk_delay,
        };

        let plan = build_chunk_plan(req.size_bytes, opts.first_chunk_size, opts.chunk_size);
        let (first_offset, first_len) = plan[0];

        // 2a. Always upload chunk 0 FIRST so `Pending -> Uploading` transitions immediately
        //     and wakes any stalled downstream readers!
        let mut confirmed_written = 0u64;
        let mut degraded_expected: Option<u64> = None;

        match send_single_chunk_with_retries(&ctx, first_offset, first_len).await? {
            ChunkSendOutcome::Uploaded { written_bytes } => {
                confirmed_written = written_bytes;
            }
            ChunkSendOutcome::OffsetMismatch { expected_offset } => {
                warn!(
                    key = clean_key,
                    got_offset = first_offset,
                    expected_offset,
                    "chunk 0 returned 409 offset_mismatch; continuing sequentially from expected_offset"
                );
                degraded_expected = Some(expected_offset);
            }
        }

        // 2b. Upload remaining chunks either sequentially or pipelined concurrently up to
        //     `max_in_flight_chunks`.
        if let Some(expected) = degraded_expected {
            upload_remaining_sequential(&ctx, expected, opts.chunk_size).await?;
        } else if plan.len() > 1 {
            let max_in_flight = opts.max_in_flight_chunks.max(1);
            if max_in_flight == 1 {
                upload_remaining_sequential(
                    &ctx,
                    confirmed_written.max(first_len as u64),
                    opts.chunk_size,
                )
                .await?;
            } else {
                let sem = Arc::new(Semaphore::new(max_in_flight));
                let mut join_set: JoinSet<Result<ChunkSendOutcome, ChunkedUploadError>> =
                    JoinSet::new();
                let mut next_idx = 1usize;
                let mut first_error: Option<ChunkedUploadError> = None;

                while (next_idx < plan.len()
                    && degraded_expected.is_none()
                    && first_error.is_none())
                    || !join_set.is_empty()
                {
                    while next_idx < plan.len()
                        && degraded_expected.is_none()
                        && first_error.is_none()
                        && join_set.len() < max_in_flight
                    {
                        let permit = sem.clone().acquire_owned().await.map_err(|_| {
                            ChunkedUploadError::Retryable {
                                status: None,
                                message: "chunk upload semaphore closed".to_string(),
                            }
                        })?;
                        let (offset, len) = plan[next_idx];
                        let task_ctx = ctx.clone();
                        join_set.spawn(async move {
                            let _permit = permit;
                            send_single_chunk_with_retries(&task_ctx, offset, len).await
                        });
                        next_idx += 1;
                    }

                    if let Some(joined) = join_set.join_next().await {
                        match joined {
                            Ok(Ok(ChunkSendOutcome::Uploaded { written_bytes })) => {
                                confirmed_written = confirmed_written.max(written_bytes);
                            }
                            Ok(Ok(ChunkSendOutcome::OffsetMismatch { expected_offset })) => {
                                // Stop launching new concurrent chunks and let any already-in-flight
                                // chunks drain cleanly so we don't abort a partial sequential write
                                // on a legacy server, then resume sequentially!
                                degraded_expected = Some(
                                    degraded_expected
                                        .map_or(expected_offset, |prev| prev.max(expected_offset)),
                                );
                            }
                            Ok(Err(err)) => {
                                if first_error.is_none() {
                                    first_error = Some(err);
                                    join_set.abort_all();
                                }
                            }
                            Err(join_err) => {
                                if !join_err.is_cancelled() && first_error.is_none() {
                                    first_error = Some(ChunkedUploadError::Retryable {
                                        status: None,
                                        message: format!("chunk task failed: {join_err}"),
                                    });
                                    join_set.abort_all();
                                }
                            }
                        }
                    }
                }

                if let Some(err) = first_error {
                    return Err(err);
                }

                if let Some(expected) = degraded_expected {
                    let resume_offset = confirmed_written.max(expected);
                    warn!(
                        key = clean_key,
                        expected_offset = expected,
                        confirmed_written,
                        resume_offset,
                        "server returned 409 offset_mismatch during pipelined upload; degrading to sequential max_in_flight=1"
                    );
                    upload_remaining_sequential(&ctx, resume_offset, opts.chunk_size).await?;
                }
            }
        }
    }

    // 3. Finalize chunked upload (`POST /v1/upload-complete/{key}`, idempotent on `Ready`).
    let response =
        send_complete_request(http, clean_base, clean_key, Some(&upload_id), req, opts).await?;
    Ok(UploadOutcome {
        response,
        mode: UploadMode::RelayChunked,
    })
}

/// Upload a local file using hybrid direct-to-R2 presigned multipart or adaptive pipelined
/// HTTP chunks (`512 KiB` first chunk -> `8 MiB` steady-state, `max_in_flight_chunks`, default 3)
/// followed by completion, returning the [`UploadCompleteResponse`].
///
/// Use [`upload_file_with_mode`] if you also need the [`UploadMode`] telemetry (`direct_r2` vs
/// `relay_chunked`).
pub async fn upload_file_chunked(
    http: &Client,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadCompleteResponse, ChunkedUploadError> {
    upload_file_with_mode(http, req, opts)
        .await
        .map(|o| o.response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_plan_uses_512k_first_chunk_then_8m_chunks() {
        let total = 20 * 1024 * 1024 + 123;
        let plan = build_chunk_plan(total, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_UPLOAD_CHUNK_SIZE);
        assert_eq!(
            plan,
            vec![
                (0, 512 * 1024),
                (512 * 1024, 8 * 1024 * 1024),
                (512 * 1024 + 8 * 1024 * 1024, 8 * 1024 * 1024),
                (
                    512 * 1024 + 16 * 1024 * 1024,
                    total as usize - (512 * 1024 + 16 * 1024 * 1024),
                ),
            ]
        );
    }

    #[test]
    fn chunk_plan_handles_zero_and_small_files() {
        assert_eq!(
            build_chunk_plan(0, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_UPLOAD_CHUNK_SIZE),
            vec![(0, 0)]
        );
        assert_eq!(
            build_chunk_plan(100_000, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_UPLOAD_CHUNK_SIZE),
            vec![(0, 100_000)]
        );
        // When chunk_size < first_chunk_size, chunk 0 respects chunk_size.
        assert_eq!(
            build_chunk_plan(200 * 1024, DEFAULT_FIRST_CHUNK_SIZE, 64 * 1024),
            vec![
                (0, 64 * 1024),
                (64 * 1024, 64 * 1024),
                (128 * 1024, 64 * 1024),
                (192 * 1024, 8 * 1024),
            ]
        );
    }
}
