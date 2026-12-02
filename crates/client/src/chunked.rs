use std::io::SeekFrom;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use forge_artifacts_core::{
    ArtifactPhase, RegisterRequest, RegisterResponse, UploadChunkResponse, UploadCompleteResponse,
};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tracing::warn;

/// Default per-request HTTP chunk size (4 MiB). Small enough to cross Render/Cloudflare
/// edge proxies in ~1-2s so stalled downloaders receive live bytes immediately.
pub const DEFAULT_UPLOAD_CHUNK_SIZE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct ChunkedUploadOptions {
    pub chunk_size: usize,
    pub max_chunk_retries: usize,
    pub initial_chunk_backoff: Duration,
    pub max_complete_retries: usize,
    pub test_chunk_delay: Option<Duration>,
}

impl Default for ChunkedUploadOptions {
    fn default() -> Self {
        Self {
            chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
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
}

impl ChunkedUploadError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Retryable { .. })
    }

    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Retryable { status, .. } | Self::Fatal { status, .. } => *status,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Retryable { message, .. } | Self::Fatal { message, .. } => message,
        }
    }
}

#[derive(Debug, Deserialize)]
struct OffsetMismatchErrorBody {
    #[serde(default)]
    expected_offset: Option<u64>,
}

async fn read_full_or_eof(file: &mut File, buf: &mut [u8]) -> Result<usize, std::io::Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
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

/// Upload a local file using sequential HTTP chunks (`POST /v1/upload-chunk/{key}`) followed by
/// `POST /v1/upload-complete/{key}`, with automatic registration, per-chunk exponential backoff
/// retries, `409 expected_offset` re-sync, and 0-byte file support.
pub async fn upload_file_chunked(
    http: &Client,
    req: &ChunkedUploadRequest<'_>,
    opts: &ChunkedUploadOptions,
) -> Result<UploadCompleteResponse, ChunkedUploadError> {
    let clean_base = req.base_url.trim_end_matches('/');
    let clean_key = req.key.trim_start_matches('/');

    // 1. Register if `existing_upload_id` is absent.
    let (upload_id, already_ready) = match req.existing_upload_id.filter(|s| !s.trim().is_empty()) {
        Some(uid) => (uid.to_string(), false),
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
                        return Ok(done);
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

    // 2. Stream sequential chunks unless registration indicated artifact is already Ready.
    if !already_ready {
        let mut file = File::open(req.file_path)
            .await
            .map_err(|e| ChunkedUploadError::Fatal {
                status: None,
                message: format!("cannot open artifact file {}: {e}", req.file_path.display()),
            })?;

        let chunk_size = opts.chunk_size.max(1);
        let mut buf = vec![0u8; chunk_size];
        let mut offset: u64 = 0;
        let mut sent_any = false;
        let mut resync_count = 0usize;
        let max_resyncs = opts.max_chunk_retries.saturating_add(8);
        let chunk_url = format!("{clean_base}/v1/upload-chunk/{clean_key}");

        loop {
            let bytes_read = read_full_or_eof(&mut file, &mut buf).await.map_err(|e| {
                ChunkedUploadError::Fatal {
                    status: None,
                    message: format!("failed reading artifact at offset {offset}: {e}"),
                }
            })?;

            if bytes_read == 0 && (sent_any || req.size_bytes > 0) {
                break;
            }

            if let Some(delay) = opts.test_chunk_delay {
                tokio::time::sleep(delay).await;
            }

            let chunk_bytes = Bytes::copy_from_slice(&buf[..bytes_read]);
            let mut chunk_backoff = opts.initial_chunk_backoff;
            let mut chunk_attempt = 0usize;

            loop {
                let mut r = http
                    .post(&chunk_url)
                    .timeout(Duration::from_secs(120))
                    .header("content-type", req.content_type)
                    .header("x-upload-id", &upload_id)
                    .header("x-upload-offset", offset.to_string())
                    .header("x-artifact-size", req.size_bytes.to_string())
                    .header("x-artifact-sha256", req.sha256)
                    .body(chunk_bytes.clone());
                if let Some(tok) = req.token.filter(|t| !t.is_empty()) {
                    r = r.bearer_auth(tok);
                }
                if let Some(ttl) = req.ttl_secs {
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
                            offset = parsed.written_bytes;
                            file.seek(SeekFrom::Start(offset)).await.map_err(|e| {
                                ChunkedUploadError::Fatal {
                                    status: None,
                                    message: format!("failed seeking artifact to {offset}: {e}"),
                                }
                            })?;
                            sent_any = true;
                            break;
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

                        // 409 Conflict -> auto re-sync if server sent `expected_offset`.
                        if status == StatusCode::CONFLICT {
                            if let Ok(err_body) =
                                serde_json::from_str::<OffsetMismatchErrorBody>(&body)
                            {
                                if let Some(expected) = err_body.expected_offset {
                                    if expected <= req.size_bytes && resync_count < max_resyncs {
                                        resync_count += 1;
                                        warn!(
                                            key = clean_key,
                                            got_offset = offset,
                                            expected_offset = expected,
                                            "re-syncing upload chunk offset after 409 offset_mismatch"
                                        );
                                        offset = expected;
                                        file.seek(SeekFrom::Start(offset)).await.map_err(|e| {
                                            ChunkedUploadError::Fatal {
                                                status: None,
                                                message: format!(
                                                    "failed seeking artifact to expected offset {offset}: {e}"
                                                ),
                                            }
                                        })?;
                                        sent_any = offset > 0;
                                        break;
                                    }
                                }
                            }
                            return Err(ChunkedUploadError::Retryable {
                                status: Some(st_u16),
                                message: format!("upload-chunk HTTP {status}: {body}"),
                            });
                        }

                        // Interrupted chunk stream (`400 upload_interrupted`) is transient and retryable per chunk.
                        let transient_400 = status == StatusCode::BAD_REQUEST
                            && body.contains("upload_interrupted");
                        if is_non_retryable_status(status) && !transient_400 {
                            return Err(ChunkedUploadError::Fatal {
                                status: Some(st_u16),
                                message: format!("upload-chunk HTTP {status}: {body}"),
                            });
                        }

                        if chunk_attempt >= opts.max_chunk_retries {
                            return Err(ChunkedUploadError::Retryable {
                                status: Some(st_u16),
                                message: format!(
                                    "upload-chunk failed after {} retries at offset {offset}: HTTP {status}: {body}",
                                    opts.max_chunk_retries
                                ),
                            });
                        }
                        chunk_attempt += 1;
                        warn!(
                            key = clean_key,
                            offset,
                            attempt = chunk_attempt,
                            status = st_u16,
                            "upload-chunk failed transiently; retrying chunk"
                        );
                    }
                    Err(e) => {
                        if chunk_attempt >= opts.max_chunk_retries {
                            return Err(ChunkedUploadError::Retryable {
                                status: None,
                                message: format!(
                                    "upload-chunk network error after {} retries at offset {offset}: {e}",
                                    opts.max_chunk_retries
                                ),
                            });
                        }
                        chunk_attempt += 1;
                        warn!(
                            key = clean_key,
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

            if req.size_bytes == 0 && sent_any {
                break;
            }
        }
    }

    // 3. Finalize chunked upload (`POST /v1/upload-complete/{key}`, idempotent on `Ready`).
    send_complete_request(http, clean_base, clean_key, Some(&upload_id), req, opts).await
}
