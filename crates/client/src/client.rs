use std::fmt;
use std::io::{Read, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use bytes::Bytes;
use forge_artifacts_core::{
    DeletePrefixResponse, JanitorReport, LeaseResponse, SweepRequest, UploadCompleteResponse,
};
use futures::StreamExt;
use reqwest::{header, Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::chunked::{
    upload_file_with_mode, ChunkedUploadOptions, ChunkedUploadRequest, UploadOutcome,
};
use crate::daemon::{HandoffResponse, JobRecord, JobStatus, ReadThroughRequest, UploadPriority};

const TAR_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Standard 4-byte Zstandard frame magic header (`0x28 0xB5 0x2F 0xFD`).
pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// Default Zstandard compression level used when streaming compression is enabled.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Minimum Zstandard compression level supported by `--compress-level`.
pub const MIN_ZSTD_LEVEL: i32 = 1;

/// Maximum Zstandard compression level supported by `--compress-level`.
pub const MAX_ZSTD_LEVEL: i32 = 19;

/// Default maximum attempts for presigned R2 GET downloads on transient errors (`429`/`5xx`/transport).
pub const DEFAULT_R2_GET_MAX_ATTEMPTS: usize = 5;

/// Default initial exponential backoff delay for presigned R2 GET retries (`250ms` -> `4s`).
pub const DEFAULT_R2_GET_INITIAL_BACKOFF: Duration = Duration::from_millis(250);

/// Default maximum exponential backoff delay for presigned R2 GET retries (`4s`).
pub const DEFAULT_R2_GET_MAX_BACKOFF: Duration = Duration::from_secs(4);

/// Default per-read socket stall timeout on HTTP/R2/local streams.
pub const DEFAULT_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default TCP keepalive probe interval on HTTP/R2/local sockets.
pub const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Default response-header timeout when probing the local runner daemon (`GET /v1/local/{key}`).
pub const DEFAULT_LOCAL_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-request timeout for control-plane requests (`acquire_lease`, `head_sha256`).
pub const DEFAULT_CONTROL_PLANE_TIMEOUT: Duration = Duration::from_secs(30);

/// File extensions that are already compressed and should be bypassed by `CompressionMode::Auto`.
const COMPRESSED_EXTENSIONS: &[&str] = &[
    "zst", "zstd", "gz", "tgz", "xz", "txz", "bz2", "tbz2", "lz4", "lzma", "br", "7z", "zip",
    "whl", "jar", "war", "apk", "ipa", "dmg", "png", "jpg", "jpeg", "webp", "avif", "gif", "mp4",
    "mkv", "webm", "mov", "mp3", "ogg", "flac", "aac", "woff2", "deb", "rpm",
];

/// Streaming compression mode for tar handoffs (`none`, `auto`, or `zstd`).
///
/// - `none` (default): stream uncompressed `.tar` (100% safe for rolling upgrades with older
///   v0.3/v0.4.0 `fetch --extract` clients that do not yet sniff zstd magic bytes).
/// - `auto`: inspect input paths and enable streaming `zstd` unless all input regular files are
///   already compressed (by extension or compressed format magic bytes).
/// - `zstd`: unconditionally wrap the tar stream in streaming `zstd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum CompressionMode {
    #[default]
    None,
    Auto,
    Zstd,
}

impl CompressionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Auto => "auto",
            Self::Zstd => "zstd",
        }
    }
}

impl fmt::Display for CompressionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompressionMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "auto" => Ok(Self::Auto),
            "zstd" | "zst" => Ok(Self::Zstd),
            other => Err(format!(
                "invalid compression mode '{other}' (expected none, auto, or zstd)"
            )),
        }
    }
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("server returned HTTP {status}: {body}")]
    ServerStatus { status: u16, body: String },
    #[error("artifact not found after waiting {waited_secs}s: {key}")]
    NotFoundTimeout { key: String, waited_secs: u64 },
    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("handoff job {job_id} was not committed to the artifact cache: {reason}")]
    HandoffNotCommitted { job_id: String, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchOptions {
    /// How long to wait/poll if the producer has not yet registered the key.
    pub wait_for_registration: Duration,
    /// Maximum Range-resume retries if a live stream drops transiently.
    pub max_stream_retries: usize,
    /// Optional explicit SHA-256 to verify against (in addition to server header/lease SHA-256).
    pub expected_sha256: Option<String>,
    /// Optional local runner daemon URL to probe (`GET /v1/local/{key}`) before contacting WAN.
    #[serde(default)]
    pub daemon_url: Option<String>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            wait_for_registration: Duration::from_secs(30),
            max_stream_retries: 5,
            expected_sha256: None,
            daemon_url: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchResult {
    pub key: String,
    pub mode: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "via", rename_all = "snake_case")]
pub enum HandoffOutcome {
    Daemon(HandoffResponse),
    DirectUpload(UploadOutcome),
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("temp file path present")
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn make_fetch_part_path(dest_path: &Path) -> PathBuf {
    let parent = dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest_path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_else(|| std::borrow::Cow::Borrowed("artifact"));
    parent.join(format!(".{file_name}.forge-part-{}", Uuid::new_v4()))
}

struct StagingDirGuard(Option<PathBuf>);

impl StagingDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("staging dir path present")
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagingDirGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

/// Sync `std::io::Write` adapter that batches bytes into 64 KiB `Bytes` chunks and pushes them
/// into a bounded Tokio mpsc channel for zero-temp-file HTTP streaming.
struct ChannelTarWriter {
    tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    buf: Vec<u8>,
}

impl ChannelTarWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(TAR_STREAM_CHUNK_BYTES),
        }
    }

    fn send_chunk(&self, chunk: Bytes) -> std::io::Result<()> {
        self.tx.blocking_send(Ok(chunk)).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "tar stream receiver dropped",
            )
        })
    }
}

impl Write for ChannelTarWriter {
    fn write(&mut self, mut input: &[u8]) -> std::io::Result<usize> {
        let total = input.len();
        while !input.is_empty() {
            if self.buf.is_empty() && input.len() >= TAR_STREAM_CHUNK_BYTES {
                self.send_chunk(Bytes::copy_from_slice(&input[..TAR_STREAM_CHUNK_BYTES]))?;
                input = &input[TAR_STREAM_CHUNK_BYTES..];
            } else {
                let take = (TAR_STREAM_CHUNK_BYTES - self.buf.len()).min(input.len());
                self.buf.extend_from_slice(&input[..take]);
                input = &input[take..];
                if self.buf.len() >= TAR_STREAM_CHUNK_BYTES {
                    let full = std::mem::replace(
                        &mut self.buf,
                        Vec::with_capacity(TAR_STREAM_CHUNK_BYTES),
                    );
                    self.send_chunk(Bytes::from(full))?;
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let tail = std::mem::take(&mut self.buf);
            self.send_chunk(Bytes::from(tail))?;
        }
        Ok(())
    }
}

/// Sync `std::io::Read` adapter backed by a bounded Tokio mpsc channel for streaming HTTP bytes
/// directly into a blocking `tar::Archive` unpacker without touching a temporary `.tar` file.
struct ChannelPipeReader {
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    current: Bytes,
}

impl ChannelPipeReader {
    fn new(rx: tokio::sync::mpsc::Receiver<Bytes>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
        }
    }
}

impl Read for ChannelPipeReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(chunk) => self.current = chunk,
                None => return Ok(0),
            }
        }
        let n = self.current.len().min(buf.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        self.current = self.current.slice(n..);
        Ok(n)
    }
}

enum StreamExtractOutcome {
    Complete { size_bytes: u64, sha256: String },
    NetworkDrop(String),
}

enum LocalDaemonProbe {
    Hit {
        resp: reqwest::Response,
        header_sha: Option<String>,
    },
    Miss,
    Unreachable,
}

fn build_artifact_http_clients(
    read_timeout: Duration,
    local_probe_timeout: Duration,
) -> Result<(Client, Client, Client, Client), ClientError> {
    let http = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(read_timeout)
        .tcp_keepalive(DEFAULT_TCP_KEEPALIVE)
        .timeout(Duration::from_secs(1800))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ClientError::Http(e.to_string()))?;
    let r2_http = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(read_timeout)
        .tcp_keepalive(DEFAULT_TCP_KEEPALIVE)
        .timeout(Duration::from_secs(1800))
        .build()
        .map_err(|e| ClientError::Http(e.to_string()))?;
    let local_http = Client::builder()
        .connect_timeout(Duration::from_millis(500).min(local_probe_timeout))
        .read_timeout(read_timeout)
        .tcp_keepalive(DEFAULT_TCP_KEEPALIVE)
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| ClientError::Http(e.to_string()))?;
    // Dedicated local daemon read-through client: fast 500ms connect + TCP keepalive, no short
    // header read_timeout because the daemon may spend >30s fetching a large WAN artifact once
    // on behalf of all local shards (the daemon's own `r2_http` enforces per-chunk read_timeout).
    let daemon_wait_http = Client::builder()
        .connect_timeout(Duration::from_millis(500))
        .tcp_keepalive(DEFAULT_TCP_KEEPALIVE)
        .timeout(Duration::from_secs(1800))
        .build()
        .map_err(|e| ClientError::Http(e.to_string()))?;
    Ok((http, r2_http, local_http, daemon_wait_http))
}

pub struct ArtifactClient {
    base_url: String,
    token: Option<String>,
    http: Client,
    /// Separate client that does NOT send our Bearer token when following presigned R2 URLs!
    r2_http: Client,
    /// Fast-fail client for probing local runner daemon / LAN peer cache.
    local_http: Client,
    /// Local daemon read-through client for coalesced WAN fetches.
    daemon_wait_http: Client,
    read_timeout: Duration,
    local_probe_timeout: Duration,
    control_plane_timeout: Duration,
    chunk_upload_opts: ChunkedUploadOptions,
    r2_get_initial_backoff: Duration,
}

impl ArtifactClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, ClientError> {
        let read_timeout = DEFAULT_HTTP_READ_TIMEOUT;
        let local_probe_timeout = DEFAULT_LOCAL_PROBE_TIMEOUT;
        let (http, r2_http, local_http, daemon_wait_http) =
            build_artifact_http_clients(read_timeout, local_probe_timeout)?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
            http,
            r2_http,
            local_http,
            daemon_wait_http,
            read_timeout,
            local_probe_timeout,
            control_plane_timeout: DEFAULT_CONTROL_PLANE_TIMEOUT,
            chunk_upload_opts: ChunkedUploadOptions::default(),
            r2_get_initial_backoff: DEFAULT_R2_GET_INITIAL_BACKOFF,
        })
    }

    pub fn with_chunk_upload_options(mut self, opts: ChunkedUploadOptions) -> Self {
        self.chunk_upload_opts = opts;
        self
    }

    /// Override the per-read socket stall timeout on `http`, `r2_http`, and `local_http`
    /// (useful for deterministic stall/timeout tests while preserving 30s in production).
    pub fn with_read_timeout(mut self, read_timeout: Duration) -> Result<Self, ClientError> {
        let (http, r2_http, local_http, daemon_wait_http) =
            build_artifact_http_clients(read_timeout, self.local_probe_timeout)?;
        self.http = http;
        self.r2_http = r2_http;
        self.local_http = local_http;
        self.daemon_wait_http = daemon_wait_http;
        self.read_timeout = read_timeout;
        Ok(self)
    }

    /// Override the response-header timeout for probing the local daemon (`GET /v1/local/{key}`).
    pub fn with_local_probe_timeout(mut self, timeout: Duration) -> Self {
        self.local_probe_timeout = timeout;
        self
    }

    /// Override the per-request timeout for control-plane calls (`acquire_lease`, `head_sha256`).
    pub fn with_control_plane_timeout(mut self, timeout: Duration) -> Self {
        self.control_plane_timeout = timeout;
        self
    }

    /// Override the initial exponential backoff delay for presigned R2 GET retries
    /// (useful for keeping unit/integration tests fast while preserving 250ms–4s in production).
    pub fn with_r2_get_retry_backoff(mut self, initial_backoff: Duration) -> Self {
        self.r2_get_initial_backoff = initial_backoff;
        self
    }

    /// Perform a presigned R2 `GET` with exponential backoff (`250ms`–`4s` by default) on
    /// transient transport errors and HTTP `429`/`500`/`502`/`503`/`504`, failing fast on
    /// non-retryable `4xx` (`400`/`401`/`403`/`404`).
    pub async fn r2_get_with_retry(
        &self,
        url: &str,
        max_attempts: usize,
    ) -> Result<reqwest::Response, ClientError> {
        self.r2_get_with_retry_backoff(
            url,
            max_attempts,
            self.r2_get_initial_backoff,
            DEFAULT_R2_GET_MAX_BACKOFF,
        )
        .await
    }

    /// Perform a presigned R2 `GET` with explicit `initial_backoff` and `max_backoff` bounds.
    pub async fn r2_get_with_retry_backoff(
        &self,
        url: &str,
        max_attempts: usize,
        initial_backoff: Duration,
        max_backoff: Duration,
    ) -> Result<reqwest::Response, ClientError> {
        let attempts = max_attempts.max(1);
        let cap = max_backoff.max(initial_backoff);
        let mut backoff = initial_backoff;

        for attempt in 1..=attempts {
            match self.r2_http.get(url).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(resp);
                    }
                    let body = resp.text().await.unwrap_or_default();
                    if is_retryable_r2_get_status(status) && attempt < attempts {
                        warn!(
                            attempt,
                            max_attempts = attempts,
                            status = status.as_u16(),
                            backoff_ms = backoff.as_millis() as u64,
                            "presigned R2 GET returned transient status; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(cap);
                        continue;
                    }
                    return Err(ClientError::ServerStatus {
                        status: status.as_u16(),
                        body,
                    });
                }
                Err(err) => {
                    if attempt < attempts {
                        warn!(
                            attempt,
                            max_attempts = attempts,
                            error = %err,
                            backoff_ms = backoff.as_millis() as u64,
                            "presigned R2 GET transport error; retrying"
                        );
                        tokio::time::sleep(backoff).await;
                        backoff = backoff.saturating_mul(2).min(cap);
                        continue;
                    }
                    return Err(ClientError::Http(err.to_string()));
                }
            }
        }
        unreachable!("retry loop returns on final attempt")
    }

    /// Block until a daemon handoff job is durably committed to the artifact cache.
    ///
    /// Polls `GET {daemon_url}/status/{job_id}` until the job is `completed` (the server has
    /// completed the multipart upload, verified the object and marked it `Ready`). Returns
    /// [`ClientError::HandoffNotCommitted`] when the job is `failed`, unknown to the daemon, or
    /// still pending when `timeout` elapses, so callers can take their fallback path instead of
    /// reporting an artifact that consumers will never find. Transient errors talking to the
    /// daemon (for example a restart) are tolerated until the deadline.
    pub async fn wait_for_daemon_commit(
        &self,
        daemon_url: &str,
        job_id: &str,
        timeout: Duration,
    ) -> Result<JobRecord, ClientError> {
        let endpoint = format!("{}/status/{}", daemon_url.trim_end_matches('/'), job_id);
        let deadline = Instant::now() + timeout;
        let mut poll = Duration::from_millis(250);
        let mut last_seen: String;
        loop {
            match self
                .r2_http
                .get(&endpoint)
                .timeout(Duration::from_secs(10))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => match resp.json::<JobRecord>().await {
                    Ok(rec) => match rec.status {
                        JobStatus::Completed => return Ok(rec),
                        JobStatus::Failed => {
                            return Err(ClientError::HandoffNotCommitted {
                                job_id: job_id.to_string(),
                                reason: format!(
                                    "upload failed after {} attempt(s): {}",
                                    rec.attempts,
                                    rec.last_error.as_deref().unwrap_or("unknown error")
                                ),
                            });
                        }
                        JobStatus::Queued | JobStatus::Uploading => {
                            last_seen = format!(
                                "job still {:?} after {} attempt(s); last error: {}",
                                rec.status,
                                rec.attempts,
                                rec.last_error.as_deref().unwrap_or("none")
                            );
                        }
                    },
                    Err(e) => last_seen = format!("invalid daemon status response: {e}"),
                },
                Ok(resp) if resp.status() == StatusCode::NOT_FOUND => {
                    return Err(ClientError::HandoffNotCommitted {
                        job_id: job_id.to_string(),
                        reason: "uploader daemon no longer knows this job".to_string(),
                    });
                }
                Ok(resp) => last_seen = format!("daemon status HTTP {}", resp.status()),
                Err(e) => last_seen = format!("daemon status request failed: {e}"),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(ClientError::HandoffNotCommitted {
                    job_id: job_id.to_string(),
                    reason: format!("not committed within {}s ({last_seen})", timeout.as_secs()),
                });
            }
            tokio::time::sleep(poll.min(deadline - now)).await;
            poll = (poll * 2).min(Duration::from_secs(5));
        }
    }

    /// Hand off a single file to the local runner uploader daemon by streaming its body over HTTP
    /// (`PUT /v1/handoff/{key}`), falling back to direct chunked upload to `artifacts.forge-ci.com`
    /// if `fallback_direct` is true.
    pub async fn handoff(
        &self,
        daemon_url: Option<&str>,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
        move_source: bool,
        fallback_direct: bool,
    ) -> Result<HandoffOutcome, ClientError> {
        self.handoff_with_priority(
            daemon_url,
            key,
            src_path,
            ttl_secs,
            move_source,
            fallback_direct,
            UploadPriority::Normal,
        )
        .await
    }

    /// Hand off a single file with an explicit upload priority (`high`, `normal`, or `low`).
    #[allow(clippy::too_many_arguments)]
    pub async fn handoff_with_priority(
        &self,
        daemon_url: Option<&str>,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
        move_source: bool,
        fallback_direct: bool,
        priority: UploadPriority,
    ) -> Result<HandoffOutcome, ClientError> {
        if let Some(durl) = daemon_url.filter(|s| !s.trim().is_empty()) {
            let meta = tokio::fs::metadata(src_path).await?;
            let file = File::open(src_path).await?;
            let stream = ReaderStream::with_capacity(file, 64 * 1024);
            let endpoint = format!(
                "{}/v1/handoff/{}",
                durl.trim_end_matches('/'),
                key.trim_start_matches('/')
            );
            let mut req = self
                .r2_http
                .put(&endpoint)
                .timeout(Duration::from_secs(600))
                .header("content-type", "application/octet-stream")
                .header("x-artifact-size", meta.len().to_string())
                .header("x-artifact-priority", priority.as_str())
                .body(reqwest::Body::wrap_stream(stream));
            if let Some(ttl) = ttl_secs {
                req = req.header("x-artifact-ttl-secs", ttl.to_string());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    let parsed = resp
                        .json::<HandoffResponse>()
                        .await
                        .map_err(|e| ClientError::Http(e.to_string()))?;
                    if move_source {
                        let _ = tokio::fs::remove_file(src_path).await;
                    }
                    return Ok(HandoffOutcome::Daemon(parsed));
                }
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    let txt = resp.text().await.unwrap_or_default();
                    if !fallback_direct {
                        return Err(ClientError::ServerStatus {
                            status: st,
                            body: txt,
                        });
                    }
                    warn!(
                        status = st,
                        "local uploader daemon returned error; falling back to direct upload"
                    );
                }
                Err(e) => {
                    if !fallback_direct {
                        return Err(ClientError::Http(e.to_string()));
                    }
                    warn!(error = %e, "local uploader daemon unreachable; falling back to direct upload");
                }
            }
        }

        let uploaded = self
            .upload_file_direct_with_mode(key, src_path, ttl_secs)
            .await?;
        Ok(HandoffOutcome::DirectUpload(uploaded))
    }

    /// Zero-temp-file streaming tar handoff: packs `paths` on the fly in a blocking writer thread
    /// directly into `PUT {daemon_url}/v1/handoff/{key}` (writing ZERO temporary `.tar` bytes to
    /// container `/tmp`). Falls back cleanly to packing & uploading directly to
    /// `artifacts.forge-ci.com` if `fallback_direct` is true and the daemon is unreachable.
    ///
    /// Defaults to uncompressed `.tar` (`CompressionMode::None`) for full compatibility with older
    /// `fetch --extract` clients. Use [`Self::handoff_paths_streaming_with_compression`] to enable
    /// streaming `zstd` (`CompressionMode::Auto` or `CompressionMode::Zstd`).
    #[allow(clippy::too_many_arguments)]
    pub async fn handoff_paths_streaming(
        &self,
        daemon_url: Option<&str>,
        key: &str,
        base_dir: Option<&Path>,
        paths: &[PathBuf],
        ttl_secs: Option<u64>,
        fallback_direct: bool,
        priority: UploadPriority,
    ) -> Result<HandoffOutcome, ClientError> {
        self.handoff_paths_streaming_with_compression(
            daemon_url,
            key,
            base_dir,
            paths,
            ttl_secs,
            fallback_direct,
            priority,
            CompressionMode::None,
            DEFAULT_ZSTD_LEVEL,
        )
        .await
    }

    /// Zero-temp-file streaming tar handoff with optional transparent streaming `zstd` compression.
    ///
    /// Streams `tar::Builder -> [zstd::stream::write::Encoder] -> PUT {daemon_url}/v1/handoff/{key}`
    /// directly with zero temporary files. When `compression` is [`CompressionMode::Auto`], inputs
    /// are inspected first and `zstd` is bypassed if every regular file is already compressed (by
    /// extension or compressed magic bytes).
    #[allow(clippy::too_many_arguments)]
    pub async fn handoff_paths_streaming_with_compression(
        &self,
        daemon_url: Option<&str>,
        key: &str,
        base_dir: Option<&Path>,
        paths: &[PathBuf],
        ttl_secs: Option<u64>,
        fallback_direct: bool,
        priority: UploadPriority,
        compression: CompressionMode,
        compress_level: i32,
    ) -> Result<HandoffOutcome, ClientError> {
        let resolved = resolve_tar_inputs(base_dir, paths)?;
        let use_zstd = match compression {
            CompressionMode::None => false,
            CompressionMode::Zstd => true,
            CompressionMode::Auto => {
                let entries_for_probe = resolved.clone();
                tokio::task::spawn_blocking(move || {
                    should_compress_tar_entries(&entries_for_probe, CompressionMode::Auto)
                })
                .await
                .map_err(|e| {
                    ClientError::Io(std::io::Error::other(format!(
                        "compression probe join error: {e}"
                    )))
                })?
            }
        };
        let level = compress_level.clamp(MIN_ZSTD_LEVEL, MAX_ZSTD_LEVEL);
        let content_type = if use_zstd {
            "application/zstd"
        } else {
            "application/x-tar"
        };
        debug!(
            key,
            compress_mode = compression.as_str(),
            use_zstd,
            compress_level = level,
            "starting streaming tar handoff"
        );

        if let Some(durl) = daemon_url.filter(|s| !s.trim().is_empty()) {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
            let entries_for_thread = resolved.clone();
            let err_tx = tx.clone();
            let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
                let writer = ChannelTarWriter::new(tx);
                match write_resolved_paths_to_stream(&entries_for_thread, writer, use_zstd, level) {
                    Ok(_) => Ok(()),
                    Err(e) => {
                        let _ = err_tx.blocking_send(Err(std::io::Error::other(e.to_string())));
                        Err(e)
                    }
                }
            });

            let stream = futures::stream::unfold(rx, |mut rx| async move {
                rx.recv().await.map(|item| (item, rx))
            });
            let endpoint = format!(
                "{}/v1/handoff/{}",
                durl.trim_end_matches('/'),
                key.trim_start_matches('/')
            );
            let mut req = self
                .r2_http
                .put(&endpoint)
                .timeout(Duration::from_secs(600))
                .header("content-type", content_type)
                .header("x-artifact-priority", priority.as_str())
                .body(reqwest::Body::wrap_stream(stream));
            if let Some(ttl) = ttl_secs {
                req = req.header("x-artifact-ttl-secs", ttl.to_string());
            }

            let send_res = req.send().await;
            match send_res {
                Ok(resp) if resp.status().is_success() => {
                    let parsed = resp
                        .json::<HandoffResponse>()
                        .await
                        .map_err(|e| ClientError::Http(e.to_string()))?;
                    match writer_handle.await {
                        Ok(Ok(())) => return Ok(HandoffOutcome::Daemon(parsed)),
                        Ok(Err(e)) => return Err(e),
                        Err(e) => {
                            return Err(ClientError::Io(std::io::Error::other(format!(
                                "tar writer task panicked: {e}"
                            ))));
                        }
                    }
                }
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    let txt = resp.text().await.unwrap_or_default();
                    let _ = writer_handle.await;
                    if !fallback_direct {
                        return Err(ClientError::ServerStatus {
                            status: st,
                            body: txt,
                        });
                    }
                    warn!(
                        status = st,
                        "local uploader daemon returned error during streaming handoff; falling back to direct upload"
                    );
                }
                Err(e) => {
                    let _ = writer_handle.await;
                    if !fallback_direct {
                        return Err(ClientError::Http(e.to_string()));
                    }
                    warn!(
                        error = %e,
                        "local uploader daemon unreachable during streaming handoff; falling back to direct upload"
                    );
                }
            }
        }

        // Fallback (or no daemon configured): pack to temporary archive and upload directly.
        let ext = if use_zstd { "tar.zst" } else { "tar" };
        let tmp_tar = TempFileGuard::new(
            std::env::temp_dir().join(format!("forge-artifact-{}.{ext}", Uuid::new_v4())),
        );
        let tar_path = tmp_tar.path().to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
            let out_file = std::fs::File::create(&tar_path)?;
            write_resolved_paths_to_stream(&resolved, out_file, use_zstd, level)?;
            Ok(())
        })
        .await
        .map_err(|e| {
            ClientError::Io(std::io::Error::other(format!("tar pack join error: {e}")))
        })??;

        let uploaded = self
            .upload_file_direct_with_content_type(key, tmp_tar.path(), ttl_secs, content_type)
            .await?;
        Ok(HandoffOutcome::DirectUpload(uploaded))
    }

    /// Directly upload a local file using hybrid direct-to-R2 presigned multipart (when
    /// `size >= direct_r2_min_bytes`) or adaptive pipelined HTTP chunks
    /// (`POST /v1/upload-chunk/{key}` + `POST /v1/upload-complete/{key}`).
    pub async fn upload_file_direct(
        &self,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
    ) -> Result<UploadCompleteResponse, ClientError> {
        self.upload_file_direct_with_mode(key, src_path, ttl_secs)
            .await
            .map(|o| o.response)
    }

    /// Directly upload a local file and return both the [`UploadCompleteResponse`] and
    /// the [`crate::chunked::UploadMode`] (`direct_r2` vs `relay_chunked`) telemetry.
    pub async fn upload_file_direct_with_mode(
        &self,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
    ) -> Result<UploadOutcome, ClientError> {
        self.upload_file_direct_with_content_type(
            key,
            src_path,
            ttl_secs,
            "application/octet-stream",
        )
        .await
    }

    async fn upload_file_direct_with_content_type(
        &self,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
        content_type: &str,
    ) -> Result<UploadOutcome, ClientError> {
        let (size, sha256) = compute_file_sha256(src_path).await?;
        let req = ChunkedUploadRequest {
            base_url: &self.base_url,
            token: self.token.as_deref(),
            key,
            file_path: src_path,
            size_bytes: size,
            sha256: &sha256,
            content_type,
            ttl_secs,
            existing_upload_id: None,
        };

        let max_session_attempts = 3usize;
        let mut session_backoff = self.chunk_upload_opts.initial_chunk_backoff;
        for attempt in 1..=max_session_attempts {
            match upload_file_with_mode(&self.http, &req, &self.chunk_upload_opts).await {
                Ok(outcome) => return Ok(outcome),
                Err(err) if err.is_retryable() && attempt < max_session_attempts => {
                    warn!(
                        key,
                        attempt,
                        error = %err.message(),
                        "direct upload session failed transiently; retrying from scratch"
                    );
                    tokio::time::sleep(session_backoff).await;
                    session_backoff = (session_backoff * 2).min(Duration::from_secs(30));
                }
                Err(err) => {
                    return Err(match err.status() {
                        Some(status) => ClientError::ServerStatus {
                            status,
                            body: err.message().to_string(),
                        },
                        None => ClientError::Http(err.message().to_string()),
                    });
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    /// Probe local daemon / peer LAN cache (`GET {daemon_url}/v1/local/{key}`) with a tight
    /// connect + response-header timeout (`local_probe_timeout`, default 2s).
    async fn probe_local_daemon(&self, daemon_url: &str, key: &str) -> LocalDaemonProbe {
        let endpoint = format!(
            "{}/v1/local/{}",
            daemon_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        );
        match tokio::time::timeout(
            self.local_probe_timeout,
            self.local_http.get(&endpoint).send(),
        )
        .await
        {
            Ok(Ok(resp)) if resp.status() == StatusCode::OK => {
                let header_sha = resp
                    .headers()
                    .get("x-artifact-sha256")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                info!(key, endpoint = %endpoint, "hit local/LAN daemon artifact cache");
                LocalDaemonProbe::Hit { resp, header_sha }
            }
            Ok(Ok(resp)) => {
                debug!(
                    key,
                    status = resp.status().as_u16(),
                    "local/LAN daemon cache miss; falling through to WAN"
                );
                LocalDaemonProbe::Miss
            }
            Ok(Err(e)) => {
                debug!(
                    key,
                    error = %e,
                    "local/LAN daemon unreachable; falling through to WAN"
                );
                LocalDaemonProbe::Unreachable
            }
            Err(_) => {
                warn!(
                    key,
                    endpoint = %endpoint,
                    timeout_ms = self.local_probe_timeout.as_millis() as u64,
                    "local/LAN daemon probe timed out; falling through to WAN"
                );
                LocalDaemonProbe::Unreachable
            }
        }
    }

    /// Ask the local runner daemon to perform a single-flight read-through fetch-and-cache
    /// (`POST {daemon_url}/v1/read-through/{key}`) for a presigned R2 URL so concurrent shards
    /// on the same host share a single WAN download. Falls back cleanly (`None`) if the daemon
    /// is an older version without the endpoint (`404`/`405`), unreachable, or fails.
    async fn try_daemon_read_through(
        &self,
        daemon_url: &str,
        key: &str,
        r2_url: &str,
        expected_sha256: Option<&str>,
        expected_size: Option<u64>,
    ) -> Option<(reqwest::Response, Option<String>)> {
        let endpoint = format!(
            "{}/v1/read-through/{}",
            daemon_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        );
        let body = ReadThroughRequest {
            url: r2_url.to_string(),
            expected_sha256: expected_sha256.map(str::to_string),
            expected_size,
        };
        match self
            .daemon_wait_http
            .post(&endpoint)
            .json(&body)
            .send()
            .await
        {
            Ok(resp) if resp.status() == StatusCode::OK => {
                let header_sha = resp
                    .headers()
                    .get("x-artifact-sha256")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                info!(key, endpoint = %endpoint, "served RedirectR2 via daemon single-flight read-through");
                Some((resp, header_sha))
            }
            Ok(resp) => {
                debug!(
                    key,
                    status = resp.status().as_u16(),
                    "daemon read-through unavailable or failed; falling back to direct R2 download"
                );
                None
            }
            Err(e) => {
                warn!(
                    key,
                    error = %e,
                    "daemon read-through request failed; falling back to direct R2 download"
                );
                None
            }
        }
    }

    async fn acquire_lease(
        &self,
        key: &str,
        wait_for_registration: Duration,
    ) -> Result<LeaseResponse, ClientError> {
        const DIRECT_R2_READY_MIN_WAIT: Duration = Duration::from_secs(180);

        let lease_url = format!("{}/v1/lease/{}", self.base_url, key.trim_start_matches('/'));
        let start = Instant::now();
        let not_found_deadline = start + wait_for_registration;
        let direct_r2_deadline = start + wait_for_registration.max(DIRECT_R2_READY_MIN_WAIT);

        loop {
            let mut req = self
                .http
                .post(&lease_url)
                .timeout(self.control_plane_timeout);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;
            let status = resp.status();
            let now = Instant::now();
            if (status == StatusCode::NOT_FOUND || is_retryable_r2_get_status(status))
                && now < not_found_deadline
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            if status == StatusCode::CONFLICT {
                let body = resp.text().await.unwrap_or_default();
                if is_direct_r2_inflight_conflict(&body) && now < direct_r2_deadline {
                    debug!(
                        key,
                        elapsed_secs = start.elapsed().as_secs(),
                        "artifact is uploading directly to R2; polling lease until ready"
                    );
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                }
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                if status == StatusCode::NOT_FOUND {
                    return Err(ClientError::NotFoundTimeout {
                        key: key.to_string(),
                        waited_secs: wait_for_registration.as_secs(),
                    });
                }
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            return resp
                .json::<LeaseResponse>()
                .await
                .map_err(|e| ClientError::Http(e.to_string()));
        }
    }

    /// Fetch an artifact to a local file:
    /// - If `opts.daemon_url` is set, probes local/LAN daemon cache first (`mode == "local_lan"`).
    /// - If Ready in R2 -> direct download from presigned R2 URL (`mode == "r2_direct"`).
    /// - If Pending / Uploading / Committing -> join cut-through disk-spooled stream (`mode == "stream_lease"`),
    ///   stalling cleanly as bytes arrive and resuming via Range if a transient drop occurs.
    pub async fn fetch(
        &self,
        key: &str,
        dest_path: &Path,
        opts: FetchOptions,
    ) -> Result<FetchResult, ClientError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        // Unique sibling temp file per call with RAII cleanup so concurrent fetches targeting
        // files with the same stem (e.g. `foo.tar` and `foo.bin`) never collide or leak on error.
        let mut part_guard = TempFileGuard::new(make_fetch_part_path(dest_path));

        // 1. Local / peer LAN cache fast-path.
        let daemon_url = opts.daemon_url.as_deref().filter(|s| !s.trim().is_empty());
        let mut daemon_reachable = false;
        if let Some(durl) = daemon_url {
            match self.probe_local_daemon(durl, key).await {
                LocalDaemonProbe::Hit { resp, header_sha } => {
                    let (written, actual_sha) =
                        write_response_to_file(resp, part_guard.path()).await?;
                    let verify_target = opts.expected_sha256.or(header_sha);
                    if let Some(exp) = verify_target {
                        if exp != actual_sha {
                            return Err(ClientError::DigestMismatch {
                                expected: exp,
                                actual: actual_sha,
                            });
                        }
                    }
                    tokio::fs::rename(part_guard.path(), dest_path).await?;
                    part_guard.disarm();
                    return Ok(FetchResult {
                        key: key.to_string(),
                        mode: "local_lan".to_string(),
                        size_bytes: written,
                        sha256: actual_sha,
                        output_path: dest_path.to_path_buf(),
                    });
                }
                LocalDaemonProbe::Miss => {
                    daemon_reachable = true;
                }
                LocalDaemonProbe::Unreachable => {}
            }
        }

        // 2. WAN lease protocol (`r2_direct` or `stream_lease`).
        let lease = self.acquire_lease(key, opts.wait_for_registration).await?;

        let (mode, expected_sha, total_written, actual_sha) = match lease {
            LeaseResponse::RedirectR2 {
                url,
                size_bytes,
                sha256,
                ..
            } => {
                let verify_hint = opts.expected_sha256.as_deref().or(sha256.as_deref());
                let read_through = if daemon_reachable {
                    if let Some(durl) = daemon_url {
                        self.try_daemon_read_through(durl, key, &url, verify_hint, Some(size_bytes))
                            .await
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((resp, header_sha)) = read_through {
                    match write_response_to_file(resp, part_guard.path()).await {
                        Ok((written, got_sha)) => (
                            "r2_direct".to_string(),
                            sha256.or(header_sha),
                            written,
                            got_sha,
                        ),
                        Err(err) => {
                            warn!(
                                key,
                                error = %err,
                                "daemon read-through stream interrupted; falling back to direct R2"
                            );
                            let (written, got_sha) = self
                                .download_url_to_file(&url, part_guard.path(), false)
                                .await?;
                            ("r2_direct".to_string(), sha256, written, got_sha)
                        }
                    }
                } else {
                    info!(key, "fetching artifact directly from presigned R2 URL");
                    let (written, got_sha) = self
                        .download_url_to_file(&url, part_guard.path(), false)
                        .await?;
                    ("r2_direct".to_string(), sha256, written, got_sha)
                }
            }
            LeaseResponse::StreamLease {
                stream_url, sha256, ..
            } => {
                info!(key, "joining live cut-through spool stream");
                let full_url =
                    if stream_url.starts_with("http://") || stream_url.starts_with("https://") {
                        stream_url
                    } else {
                        format!("{}{}", self.base_url, stream_url)
                    };
                let (written, got_sha) = self
                    .download_stream_with_resume(
                        &full_url,
                        part_guard.path(),
                        opts.max_stream_retries,
                    )
                    .await?;
                // If SHA-256 wasn't known at lease start, fetch final SHA-256 via HEAD now!
                let final_sha = match sha256 {
                    Some(s) => Some(s),
                    None => self.head_sha256(key).await,
                };
                ("stream_lease".to_string(), final_sha, written, got_sha)
            }
        };

        let verify_target = opts.expected_sha256.or(expected_sha);
        if let Some(exp) = verify_target {
            if exp != actual_sha {
                return Err(ClientError::DigestMismatch {
                    expected: exp,
                    actual: actual_sha,
                });
            }
        }

        tokio::fs::rename(part_guard.path(), dest_path).await?;
        part_guard.disarm();
        Ok(FetchResult {
            key: key.to_string(),
            mode,
            size_bytes: total_written,
            sha256: actual_sha,
            output_path: dest_path.to_path_buf(),
        })
    }

    /// Streaming extract-on-download (`fetch --extract`):
    /// Streams incoming HTTP bytes (`local_lan`, `r2_direct`, AND `stream_lease`) simultaneously
    /// into a `Sha256` hasher and a blocking `tar::Archive` unpacker writing into a sibling staging
    /// directory (`.forge-artifact-staging-<uuid>`) with strict path-traversal rejection.
    ///
    /// Atomically moves/renames the staging directory into `dest_dir` ONLY AFTER EOF and SHA-256
    /// verification succeed. On any SHA-256 mismatch, truncation, or traversal error, removes the
    /// staging directory and leaves `dest_dir` completely untouched.
    ///
    /// If a `stream_lease` drops mid-stream and needs `Range` resume, falls back cleanly to
    /// temp-file Range-resume download + verified atomic extraction.
    pub async fn fetch_extract(
        &self,
        key: &str,
        dest_dir: &Path,
        opts: FetchOptions,
    ) -> Result<FetchResult, ClientError> {
        // 1. Local / peer LAN cache fast-path with streaming extract!
        let daemon_url = opts.daemon_url.as_deref().filter(|s| !s.trim().is_empty());
        let mut daemon_reachable = false;
        if let Some(durl) = daemon_url {
            match self.probe_local_daemon(durl, key).await {
                LocalDaemonProbe::Hit { resp, header_sha } => {
                    let expected = opts.expected_sha256.clone().or(header_sha);
                    let (written, actual_sha) = self
                        .stream_response_extract_verified(resp, dest_dir, expected)
                        .await?;
                    return Ok(FetchResult {
                        key: key.to_string(),
                        mode: "local_lan".to_string(),
                        size_bytes: written,
                        sha256: actual_sha,
                        output_path: dest_dir.to_path_buf(),
                    });
                }
                LocalDaemonProbe::Miss => {
                    daemon_reachable = true;
                }
                LocalDaemonProbe::Unreachable => {}
            }
        }

        // 2. WAN lease protocol (`r2_direct` or `stream_lease`).
        let lease = self.acquire_lease(key, opts.wait_for_registration).await?;
        match lease {
            LeaseResponse::RedirectR2 {
                url,
                size_bytes,
                sha256,
                ..
            } => {
                let expected = opts.expected_sha256.or(sha256);
                if daemon_reachable {
                    if let Some(durl) = daemon_url {
                        if let Some((resp, header_sha)) = self
                            .try_daemon_read_through(
                                durl,
                                key,
                                &url,
                                expected.as_deref(),
                                Some(size_bytes),
                            )
                            .await
                        {
                            let verify = expected.clone().or(header_sha);
                            match self
                                .stream_response_extract_verified(resp, dest_dir, verify)
                                .await
                            {
                                Ok((written, actual_sha)) => {
                                    return Ok(FetchResult {
                                        key: key.to_string(),
                                        mode: "r2_direct".to_string(),
                                        size_bytes: written,
                                        sha256: actual_sha,
                                        output_path: dest_dir.to_path_buf(),
                                    });
                                }
                                Err(ClientError::Http(err_msg)) => {
                                    warn!(
                                        key,
                                        error = %err_msg,
                                        "daemon read-through extract interrupted; falling back to direct R2"
                                    );
                                }
                                Err(err) => return Err(err),
                            }
                        }
                    }
                }
                info!(
                    key,
                    "streaming extract directly from presigned R2 URL (zero temp tar)"
                );
                let resp = self
                    .r2_get_with_retry(&url, DEFAULT_R2_GET_MAX_ATTEMPTS)
                    .await?;
                let mut staging_guard = create_sibling_staging_dir(dest_dir)?;
                match stream_response_into_staging(resp, staging_guard.path()).await? {
                    StreamExtractOutcome::Complete {
                        size_bytes: written,
                        sha256: actual_sha,
                    } => {
                        if let Some(exp) = expected {
                            if exp != actual_sha {
                                return Err(ClientError::DigestMismatch {
                                    expected: exp,
                                    actual: actual_sha,
                                });
                            }
                        }
                        promote_staging_dir(staging_guard.path(), dest_dir)?;
                        staging_guard.disarm();
                        Ok(FetchResult {
                            key: key.to_string(),
                            mode: "r2_direct".to_string(),
                            size_bytes: written,
                            sha256: actual_sha,
                            output_path: dest_dir.to_path_buf(),
                        })
                    }
                    StreamExtractOutcome::NetworkDrop(err_msg) => {
                        drop(staging_guard);
                        if opts.max_stream_retries == 0 {
                            return Err(ClientError::Http(err_msg));
                        }
                        warn!(
                            key,
                            error = %err_msg,
                            "RedirectR2 stream dropped mid-extract; falling back to Range-resumable temp file"
                        );
                        self.fallback_r2_extract_via_temp_file(key, &url, dest_dir, expected)
                            .await
                    }
                }
            }
            LeaseResponse::StreamLease {
                stream_url, sha256, ..
            } => {
                info!(
                    key,
                    "streaming extract from live cut-through spool stream (zero temp tar)"
                );
                let full_url =
                    if stream_url.starts_with("http://") || stream_url.starts_with("https://") {
                        stream_url
                    } else {
                        format!("{}{}", self.base_url, stream_url)
                    };

                let mut req = self.http.get(&full_url);
                if let Some(ref tok) = self.token {
                    req = req.bearer_auth(tok);
                }
                let resp = match req.send().await {
                    Ok(r) => r,
                    Err(e) => {
                        if opts.max_stream_retries == 0 {
                            return Err(ClientError::Http(e.to_string()));
                        }
                        warn!(
                            key,
                            error = %e,
                            "initial stream_lease connect failed during extract; falling back to Range-resumable temp file"
                        );
                        return self
                            .fallback_stream_extract_via_temp_file(
                                key,
                                &full_url,
                                dest_dir,
                                sha256,
                                opts.expected_sha256,
                                opts.max_stream_retries,
                            )
                            .await;
                    }
                };

                let status = resp.status();
                if status == StatusCode::FOUND || status == StatusCode::TEMPORARY_REDIRECT {
                    if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                    {
                        let loc = loc.to_string();
                        let r2_resp = self
                            .r2_get_with_retry(&loc, DEFAULT_R2_GET_MAX_ATTEMPTS)
                            .await?;
                        let expected = match opts.expected_sha256.or(sha256) {
                            Some(s) => Some(s),
                            None => self.head_sha256(key).await,
                        };
                        let (written, actual_sha) = self
                            .stream_response_extract_verified(r2_resp, dest_dir, expected)
                            .await?;
                        return Ok(FetchResult {
                            key: key.to_string(),
                            mode: "stream_lease".to_string(),
                            size_bytes: written,
                            sha256: actual_sha,
                            output_path: dest_dir.to_path_buf(),
                        });
                    }
                }
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    return Err(ClientError::ServerStatus {
                        status: status.as_u16(),
                        body,
                    });
                }

                let mut staging_guard = create_sibling_staging_dir(dest_dir)?;
                match stream_response_into_staging(resp, staging_guard.path()).await? {
                    StreamExtractOutcome::Complete {
                        size_bytes,
                        sha256: actual_sha,
                    } => {
                        let expected = match opts.expected_sha256.or(sha256) {
                            Some(s) => Some(s),
                            None => self.head_sha256(key).await,
                        };
                        if let Some(exp) = expected {
                            if exp != actual_sha {
                                return Err(ClientError::DigestMismatch {
                                    expected: exp,
                                    actual: actual_sha,
                                });
                            }
                        }
                        promote_staging_dir(staging_guard.path(), dest_dir)?;
                        staging_guard.disarm();
                        Ok(FetchResult {
                            key: key.to_string(),
                            mode: "stream_lease".to_string(),
                            size_bytes,
                            sha256: actual_sha,
                            output_path: dest_dir.to_path_buf(),
                        })
                    }
                    StreamExtractOutcome::NetworkDrop(err_msg) => {
                        drop(staging_guard);
                        if opts.max_stream_retries == 0 {
                            return Err(ClientError::Http(err_msg));
                        }
                        warn!(
                            key,
                            error = %err_msg,
                            "stream_lease dropped mid-extract; falling back cleanly to Range-resumable temp file"
                        );
                        self.fallback_stream_extract_via_temp_file(
                            key,
                            &full_url,
                            dest_dir,
                            sha256,
                            opts.expected_sha256,
                            opts.max_stream_retries,
                        )
                        .await
                    }
                }
            }
        }
    }

    async fn stream_response_extract_verified(
        &self,
        resp: reqwest::Response,
        dest_dir: &Path,
        expected_sha256: Option<String>,
    ) -> Result<(u64, String), ClientError> {
        let mut staging_guard = create_sibling_staging_dir(dest_dir)?;
        match stream_response_into_staging(resp, staging_guard.path()).await? {
            StreamExtractOutcome::Complete {
                size_bytes,
                sha256: actual_sha,
            } => {
                if let Some(exp) = expected_sha256 {
                    if exp != actual_sha {
                        return Err(ClientError::DigestMismatch {
                            expected: exp,
                            actual: actual_sha,
                        });
                    }
                }
                promote_staging_dir(staging_guard.path(), dest_dir)?;
                staging_guard.disarm();
                Ok((size_bytes, actual_sha))
            }
            StreamExtractOutcome::NetworkDrop(err_msg) => Err(ClientError::Http(err_msg)),
        }
    }

    async fn fallback_stream_extract_via_temp_file(
        &self,
        key: &str,
        full_url: &str,
        dest_dir: &Path,
        lease_sha256: Option<String>,
        explicit_sha256: Option<String>,
        max_retries: usize,
    ) -> Result<FetchResult, ClientError> {
        let tmp_tar = TempFileGuard::new(
            std::env::temp_dir().join(format!("forge-artifact-resume-{}.tar", Uuid::new_v4())),
        );
        let (written, actual_sha) = self
            .download_stream_with_resume(full_url, tmp_tar.path(), max_retries)
            .await?;
        let expected = match explicit_sha256.or(lease_sha256) {
            Some(s) => Some(s),
            None => self.head_sha256(key).await,
        };
        if let Some(exp) = expected {
            if exp != actual_sha {
                return Err(ClientError::DigestMismatch {
                    expected: exp,
                    actual: actual_sha,
                });
            }
        }
        let tar_path = tmp_tar.path().to_path_buf();
        let dest = dest_dir.to_path_buf();
        tokio::task::spawn_blocking(move || extract_tar_atomic(&tar_path, &dest))
            .await
            .map_err(|e| {
                ClientError::Io(std::io::Error::other(format!(
                    "extract task join error: {e}"
                )))
            })??;
        Ok(FetchResult {
            key: key.to_string(),
            mode: "stream_lease".to_string(),
            size_bytes: written,
            sha256: actual_sha,
            output_path: dest_dir.to_path_buf(),
        })
    }

    async fn fallback_r2_extract_via_temp_file(
        &self,
        key: &str,
        r2_url: &str,
        dest_dir: &Path,
        expected_sha256: Option<String>,
    ) -> Result<FetchResult, ClientError> {
        let tmp_tar = TempFileGuard::new(
            std::env::temp_dir().join(format!("forge-artifact-r2-resume-{}.tar", Uuid::new_v4())),
        );
        let (written, actual_sha) = self
            .download_url_to_file(r2_url, tmp_tar.path(), false)
            .await?;
        if let Some(exp) = expected_sha256 {
            if exp != actual_sha {
                return Err(ClientError::DigestMismatch {
                    expected: exp,
                    actual: actual_sha,
                });
            }
        }
        let tar_path = tmp_tar.path().to_path_buf();
        let dest = dest_dir.to_path_buf();
        tokio::task::spawn_blocking(move || extract_tar_atomic(&tar_path, &dest))
            .await
            .map_err(|e| {
                ClientError::Io(std::io::Error::other(format!(
                    "extract task join error: {e}"
                )))
            })??;
        Ok(FetchResult {
            key: key.to_string(),
            mode: "r2_direct".to_string(),
            size_bytes: written,
            sha256: actual_sha,
            output_path: dest_dir.to_path_buf(),
        })
    }

    async fn head_sha256(&self, key: &str) -> Option<String> {
        let url = format!(
            "{}/v1/artifacts/{}",
            self.base_url,
            key.trim_start_matches('/')
        );
        let mut req = self.http.head(&url).timeout(self.control_plane_timeout);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.ok()?;
        resp.headers()
            .get("x-artifact-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    }

    async fn download_url_to_file(
        &self,
        url: &str,
        part_path: &Path,
        use_auth: bool,
    ) -> Result<(u64, String), ClientError> {
        if use_auth {
            let mut req = self.http.get(url);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            return write_response_to_file(resp, part_path).await;
        }
        let dl = download_r2_to_file_with_resume(
            &self.r2_http,
            url,
            part_path,
            DEFAULT_R2_GET_MAX_ATTEMPTS,
            self.r2_get_initial_backoff,
            DEFAULT_R2_GET_MAX_BACKOFF,
            #[cfg(any(test, feature = "piece-observer"))]
            None,
        )
        .await?;
        Ok((dl.size_bytes, dl.sha256))
    }

    async fn download_stream_with_resume(
        &self,
        stream_url: &str,
        part_path: &Path,
        max_retries: usize,
    ) -> Result<(u64, String), ClientError> {
        let mut offset = 0u64;
        let mut hasher = Sha256::new();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(part_path)
            .await?;

        let mut attempts = 0usize;
        loop {
            let mut req = self.http.get(stream_url);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            if offset > 0 {
                req = req.header("range", format!("bytes={offset}-"));
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempts >= max_retries {
                        return Err(ClientError::Http(e.to_string()));
                    }
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(250 * attempts as u64)).await;
                    continue;
                }
            };

            let status = resp.status();
            // Server may redirect to R2 if the artifact finished committing between lease and connect!
            if status == StatusCode::FOUND || status == StatusCode::TEMPORARY_REDIRECT {
                if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                    let loc = loc.to_string();
                    drop(file);
                    return self.download_url_to_file(&loc, part_path, false).await;
                }
            }
            if status == StatusCode::GONE {
                let body = resp.text().await.unwrap_or_default();
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }

            let mut stream = resp.bytes_stream();
            let mut stream_err: Option<String> = None;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        file.write_all(&chunk).await?;
                        hasher.update(&chunk);
                        offset += chunk.len() as u64;
                    }
                    Err(e) => {
                        stream_err = Some(e.to_string());
                        break;
                    }
                }
            }
            file.flush().await?;

            if let Some(err_msg) = stream_err {
                if attempts >= max_retries {
                    return Err(ClientError::Http(err_msg));
                }
                attempts += 1;
                warn!(offset, attempt = attempts, error = %err_msg, "stream interrupted; attempting Range resume");
                tokio::time::sleep(Duration::from_millis(200 * attempts as u64)).await;
                continue;
            }
            return Ok((offset, hex::encode(hasher.finalize())));
        }
    }

    pub async fn sweep(
        &self,
        dry_run: bool,
        include_r2: bool,
    ) -> Result<JanitorReport, ClientError> {
        let url = format!("{}/v1/admin/janitor/sweep", self.base_url);
        let mut req = self.http.post(&url).json(&SweepRequest {
            dry_run,
            include_r2: Some(include_r2),
        });
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<JanitorReport>()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))
    }

    /// Delete all artifacts matching `prefix` via `DELETE /v1/artifacts/prefix/{prefix}`.
    pub async fn purge_prefix(&self, prefix: &str) -> Result<DeletePrefixResponse, ClientError> {
        let clean_prefix = prefix.trim().trim_start_matches('/');
        if clean_prefix.is_empty() {
            return Err(ClientError::InvalidPath(
                "prefix must not be empty".to_string(),
            ));
        }
        let url = format!("{}/v1/artifacts/prefix/{clean_prefix}", self.base_url);
        let mut req = self.http.delete(&url);
        if let Some(ref tok) = self.token {
            if !tok.is_empty() {
                req = req.bearer_auth(tok);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<DeletePrefixResponse>()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))
    }
}

fn is_retryable_r2_get_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

pub(crate) struct R2ResumeDownloadResult {
    pub size_bytes: u64,
    pub sha256: String,
    pub content_type: Option<String>,
}

/// Parse an HTTP `Content-Range` header (`bytes start-end/total` or `bytes */total`).
fn parse_content_range_header(raw: &str) -> Option<(Option<u64>, Option<u64>)> {
    let rest = raw.trim().strip_prefix("bytes ")?.trim();
    let (range_part, total_part) = rest.split_once('/')?;
    let total = if total_part.trim() == "*" {
        None
    } else {
        Some(total_part.trim().parse::<u64>().ok()?)
    };
    if range_part.trim() == "*" {
        return Some((None, total));
    }
    let (start_s, _end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    Some((Some(start), total))
}

async fn reset_resume_file(
    file: &mut File,
    offset: &mut u64,
    hasher: &mut Sha256,
) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(0)).await?;
    file.set_len(0).await?;
    *offset = 0;
    *hasher = Sha256::new();
    Ok(())
}

async fn stream_body_into_resume_file(
    resp: reqwest::Response,
    file: &mut File,
    hasher: &mut Sha256,
    offset: &mut u64,
    #[cfg(any(test, feature = "piece-observer"))] observer: &mut Option<crate::observer::Transfer>,
) -> Result<Option<String>, std::io::Error> {
    let mut stream = resp.bytes_stream();
    let mut stream_err = None;
    while let Some(item) = stream.next().await {
        match item {
            Ok(chunk) => {
                if chunk.is_empty() {
                    continue;
                }
                file.write_all(&chunk).await?;
                hasher.update(&chunk);
                #[cfg(any(test, feature = "piece-observer"))]
                if let Some(transfer) = observer {
                    transfer.push(*offset, &chunk);
                }
                *offset = offset.saturating_add(chunk.len() as u64);
            }
            Err(err) => {
                stream_err = Some(err.to_string());
                break;
            }
        }
    }
    file.flush().await?;
    Ok(stream_err)
}

enum RangeHeaderAction {
    ContinueStream,
    RestartFromZero { reason: String },
}

fn validate_partial_response_headers(
    offset: u64,
    expected_etag: &Option<String>,
    resp_etag: &Option<String>,
    expected_total_len: &mut Option<u64>,
    content_range: Option<(Option<u64>, Option<u64>)>,
) -> RangeHeaderAction {
    if let (Some(prev), Some(cur)) = (expected_etag.as_deref(), resp_etag.as_deref()) {
        if prev != cur {
            return RangeHeaderAction::RestartFromZero {
                reason: format!("ETag changed during Range resume ({prev} != {cur})"),
            };
        }
    }
    if let Some((start_opt, total_opt)) = content_range {
        if start_opt != Some(offset) {
            return RangeHeaderAction::RestartFromZero {
                reason: format!("Content-Range start {start_opt:?} did not match offset {offset}"),
            };
        }
        if let Some(total) = total_opt {
            if let Some(prev_total) = *expected_total_len {
                if prev_total != total {
                    return RangeHeaderAction::RestartFromZero {
                        reason: format!("Content-Range total changed ({prev_total} != {total})"),
                    };
                }
            } else {
                *expected_total_len = Some(total);
            }
        }
    }
    RangeHeaderAction::ContinueStream
}

/// Download a presigned R2 URL to `part_path` with bounded HTTP `Range: bytes=<N>-` resume
/// on mid-stream read timeouts, socket drops, or transient `429`/`5xx` errors.
///
/// Validates `206 Partial Content` (`Content-Range` start + matching `ETag` if present),
/// restarts cleanly from offset 0 if the origin returns `200 OK` or changes `ETag`, and
/// returns the full streaming SHA-256 digest of the completed file.
pub(crate) async fn download_r2_to_file_with_resume(
    client: &Client,
    url: &str,
    part_path: &Path,
    max_retries: usize,
    initial_backoff: Duration,
    max_backoff: Duration,
    #[cfg(any(test, feature = "piece-observer"))] mut observer: Option<crate::observer::Transfer>,
) -> Result<R2ResumeDownloadResult, ClientError> {
    let cap = max_backoff.max(initial_backoff);
    let mut backoff = initial_backoff;
    let mut retries = 0usize;
    let mut offset = 0u64;
    let mut expected_total_len: Option<u64> = None;
    let mut expected_etag: Option<String> = None;
    let mut content_type: Option<String> = None;
    let mut hasher = Sha256::new();
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(part_path)
        .await?;

    loop {
        let mut req = client.get(url);
        if offset > 0 {
            req = req.header(header::RANGE, format!("bytes={offset}-"));
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                if retries < max_retries {
                    retries += 1;
                    warn!(
                        attempt = retries,
                        max_retries,
                        offset,
                        error = %err,
                        backoff_ms = backoff.as_millis() as u64,
                        "presigned R2 GET transport error; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = backoff.saturating_mul(2).min(cap);
                    continue;
                }
                return Err(ClientError::Http(err.to_string()));
            }
        };

        let status = resp.status();
        let resp_etag = resp
            .headers()
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let resp_content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let resp_content_range = resp
            .headers()
            .get(header::CONTENT_RANGE)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_content_range_header);

        if status == StatusCode::RANGE_NOT_SATISFIABLE && offset > 0 {
            if resp_content_range.and_then(|(_, total)| total) == Some(offset) {
                return Ok(R2ResumeDownloadResult {
                    size_bytes: offset,
                    sha256: hex::encode(hasher.finalize()),
                    content_type,
                });
            }
            if retries < max_retries {
                retries += 1;
                reset_resume_file(&mut file, &mut offset, &mut hasher).await?;
                expected_etag = None;
                expected_total_len = None;
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(cap);
                continue;
            }
            let body = resp.text().await.unwrap_or_default();
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            if (is_retryable_r2_get_status(status)
                || (status == StatusCode::PRECONDITION_FAILED && offset > 0))
                && retries < max_retries
            {
                if status == StatusCode::PRECONDITION_FAILED {
                    reset_resume_file(&mut file, &mut offset, &mut hasher).await?;
                    expected_etag = None;
                    expected_total_len = None;
                }
                retries += 1;
                warn!(
                    attempt = retries,
                    max_retries,
                    offset,
                    status = status.as_u16(),
                    backoff_ms = backoff.as_millis() as u64,
                    "presigned R2 GET returned transient status; retrying"
                );
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(cap);
                continue;
            }
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }

        if offset == 0 {
            expected_etag = resp_etag;
            content_type = resp_content_type;
            expected_total_len = resp_content_range
                .and_then(|(_, total)| total)
                .or_else(|| resp.content_length());
        } else if status == StatusCode::PARTIAL_CONTENT {
            if let RangeHeaderAction::RestartFromZero { reason } = validate_partial_response_headers(
                offset,
                &expected_etag,
                &resp_etag,
                &mut expected_total_len,
                resp_content_range,
            ) {
                if retries >= max_retries {
                    return Err(ClientError::Http(reason));
                }
                retries += 1;
                warn!(
                    attempt = retries,
                    max_retries,
                    reason = %reason,
                    "restarting R2 download from offset 0"
                );
                reset_resume_file(&mut file, &mut offset, &mut hasher).await?;
                expected_etag = None;
                expected_total_len = None;
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(cap);
                continue;
            }
        } else if status == StatusCode::OK {
            warn!(
                offset,
                "presigned R2 origin returned 200 OK for Range request; restarting cleanly from byte 0"
            );
            reset_resume_file(&mut file, &mut offset, &mut hasher).await?;
            expected_etag = resp_etag;
            content_type = resp_content_type.or(content_type);
            expected_total_len = resp.content_length();
        } else {
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body: format!("unexpected HTTP {status} during Range resume"),
            });
        }

        let mut stream_err = stream_body_into_resume_file(
            resp,
            &mut file,
            &mut hasher,
            &mut offset,
            #[cfg(any(test, feature = "piece-observer"))]
            &mut observer,
        )
        .await?;
        if stream_err.is_none() {
            if let Some(total) = expected_total_len {
                if offset < total {
                    stream_err = Some(format!("premature EOF at {offset}/{total} bytes"));
                }
            }
        }
        if let Some(err_msg) = stream_err {
            if retries >= max_retries {
                return Err(ClientError::Http(err_msg));
            }
            retries += 1;
            warn!(
                attempt = retries,
                max_retries,
                offset,
                error = %err_msg,
                backoff_ms = backoff.as_millis() as u64,
                "presigned R2 download interrupted mid-stream; retrying with Range resume"
            );
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(cap);
            continue;
        }

        return Ok(R2ResumeDownloadResult {
            size_bytes: offset,
            sha256: hex::encode(hasher.finalize()),
            content_type,
        });
    }
}

async fn write_response_to_file(
    resp: reqwest::Response,
    part_path: &Path,
) -> Result<(u64, String), ClientError> {
    let mut file = File::create(part_path).await?;
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.map_err(|e| ClientError::Http(e.to_string()))?;
        file.write_all(&chunk).await?;
        hasher.update(&chunk);
        written += chunk.len() as u64;
    }
    file.flush().await?;
    Ok((written, hex::encode(hasher.finalize())))
}

async fn stream_response_into_staging(
    resp: reqwest::Response,
    staging_dir: &Path,
) -> Result<StreamExtractOutcome, ClientError> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Bytes>(16);
    let staging_owned = staging_dir.to_path_buf();
    let unpack_handle = tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
        let mut reader = ChannelPipeReader::new(rx);
        unpack_tar_strict(&mut reader, &staging_owned)?;
        // Drain any trailing zero-padding blocks after the tar EOF marker so the async HTTP
        // stream finishes cleanly and feeds every byte into the SHA-256 hasher.
        let _ = std::io::copy(&mut reader, &mut std::io::sink());
        Ok(())
    });

    let mut hasher = Sha256::new();
    let mut total_bytes = 0u64;
    let mut stream = resp.bytes_stream();
    let mut net_err: Option<String> = None;

    while let Some(chunk_res) = stream.next().await {
        match chunk_res {
            Ok(chunk) => {
                if chunk.is_empty() {
                    continue;
                }
                hasher.update(&chunk);
                total_bytes += chunk.len() as u64;
                if tx.send(chunk).await.is_err() {
                    // Unpacker stopped early (e.g. path traversal or corrupt tar); break and
                    // surface the unpacker's exact error below.
                    break;
                }
            }
            Err(e) => {
                net_err = Some(e.to_string());
                break;
            }
        }
    }
    drop(tx);

    let unpack_res = unpack_handle.await.map_err(|e| {
        ClientError::Io(std::io::Error::other(format!(
            "tar unpack task panicked: {e}"
        )))
    })?;

    if let Some(err_msg) = net_err {
        return Ok(StreamExtractOutcome::NetworkDrop(err_msg));
    }

    unpack_res?;
    Ok(StreamExtractOutcome::Complete {
        size_bytes: total_bytes,
        sha256: hex::encode(hasher.finalize()),
    })
}

async fn compute_file_sha256(path: &Path) -> Result<(u64, String), std::io::Error> {
    use tokio::io::AsyncReadExt;
    let mut f = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn resolve_tar_inputs(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
) -> Result<Vec<(PathBuf, PathBuf, bool)>, ClientError> {
    let mut resolved = Vec::with_capacity(inputs.len());
    for input in inputs {
        let abs = if input.is_absolute() {
            input.clone()
        } else if let Some(base) = base_dir {
            let joined = base.join(input);
            if input.exists() && (input.strip_prefix(base).is_ok() || !joined.exists()) {
                input.clone()
            } else {
                joined
            }
        } else {
            input.clone()
        };
        let rel: PathBuf = if let Some(base) = base_dir {
            abs.strip_prefix(base)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .or_else(|| {
                    let canon_abs = std::fs::canonicalize(&abs).ok()?;
                    let canon_base = std::fs::canonicalize(base).ok()?;
                    canon_abs
                        .strip_prefix(&canon_base)
                        .ok()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| PathBuf::from(abs.file_name().unwrap_or_default()))
        } else {
            PathBuf::from(abs.file_name().unwrap_or_default())
        };
        if abs.is_dir() {
            resolved.push((abs, rel, true));
        } else if abs.is_file() {
            resolved.push((abs, rel, false));
        } else {
            return Err(ClientError::InvalidPath(format!(
                "input path does not exist: {}",
                abs.display()
            )));
        }
    }
    Ok(resolved)
}

fn has_compressed_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|ext| {
            COMPRESSED_EXTENSIONS
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))
        })
        .unwrap_or(false)
}

fn has_compressed_magic(head: &[u8]) -> bool {
    // Zstandard frame: 28 B5 2F FD
    head.starts_with(&ZSTD_MAGIC)
        // Gzip: 1F 8B
        || head.starts_with(&[0x1F, 0x8B])
        // XZ: FD 37 7A 58 5A 00
        || head.starts_with(&[0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00])
        // Bzip2: "BZh"
        || head.starts_with(b"BZh")
        // ZIP / PK archive: 50 4B 03 04
        || head.starts_with(&[0x50, 0x4B, 0x03, 0x04])
        // LZ4 frame: 04 22 4D 18
        || head.starts_with(&[0x04, 0x22, 0x4D, 0x18])
        // 7-Zip: 37 7A BC AF 27 1C
        || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        // PNG: 89 50 4E 47
        || head.starts_with(&[0x89, 0x50, 0x4E, 0x47])
        // JPEG: FF D8 FF
        || head.starts_with(&[0xFF, 0xD8, 0xFF])
}

fn is_file_already_compressed(path: &Path) -> bool {
    if has_compressed_extension(path) {
        return true;
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut head = [0u8; 6];
    let mut filled = 0usize;
    while filled < head.len() {
        match file.read(&mut head[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    has_compressed_magic(&head[..filled])
}

fn dir_has_uncompressed_file(root: &Path) -> std::io::Result<bool> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry_res in std::fs::read_dir(&dir)? {
            let entry = entry_res?;
            let ft = entry.file_type()?;
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() && !is_file_already_compressed(&entry.path()) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn should_compress_tar_entries(
    entries: &[(PathBuf, PathBuf, bool)],
    mode: CompressionMode,
) -> bool {
    match mode {
        CompressionMode::None => false,
        CompressionMode::Zstd => true,
        CompressionMode::Auto => {
            for (abs, _rel, is_dir) in entries {
                if *is_dir {
                    match dir_has_uncompressed_file(abs) {
                        Ok(true) => return true,
                        Ok(false) => {}
                        Err(_) => return true,
                    }
                } else if !is_file_already_compressed(abs) {
                    return true;
                }
            }
            false
        }
    }
}

/// Determine whether a set of tar input paths would be zstd-compressed under `mode`.
pub fn should_compress_paths(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
    mode: CompressionMode,
) -> Result<bool, ClientError> {
    let resolved = resolve_tar_inputs(base_dir, inputs)?;
    Ok(should_compress_tar_entries(&resolved, mode))
}

fn write_resolved_paths_to_tar<W: Write>(
    entries: &[(PathBuf, PathBuf, bool)],
    writer: W,
) -> Result<W, ClientError> {
    let mut builder = tar::Builder::new(writer);
    builder.follow_symlinks(false);
    for (abs, rel, is_dir) in entries {
        if *is_dir {
            builder.append_dir_all(rel, abs)?;
        } else {
            builder.append_path_with_name(abs, rel)?;
        }
    }
    builder.finish()?;
    Ok(builder.into_inner()?)
}

fn write_resolved_paths_to_stream<W: Write>(
    entries: &[(PathBuf, PathBuf, bool)],
    writer: W,
    compress_zstd: bool,
    zstd_level: i32,
) -> Result<W, ClientError> {
    if compress_zstd {
        let level = zstd_level.clamp(MIN_ZSTD_LEVEL, MAX_ZSTD_LEVEL);
        let encoder = zstd::stream::write::Encoder::new(writer, level)?;
        let encoder = write_resolved_paths_to_tar(entries, encoder)?;
        let mut inner = encoder.finish()?;
        inner.flush()?;
        Ok(inner)
    } else {
        let mut inner = write_resolved_paths_to_tar(entries, writer)?;
        inner.flush()?;
        Ok(inner)
    }
}

/// Bundle one or more files/directories into an uncompressed tar archive (preserving executable bits).
/// Avoids wasting CPU re-compressing already-zstd-compressed `.tar.zst` archives.
pub fn pack_paths_to_tar(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
    out_tar: &Path,
) -> Result<(), ClientError> {
    pack_paths_to_tar_with_compression(
        base_dir,
        inputs,
        out_tar,
        CompressionMode::None,
        DEFAULT_ZSTD_LEVEL,
    )?;
    Ok(())
}

/// Bundle one or more files/directories into a `.tar` or streaming zstd-compressed `.tar.zst`
/// archive (preserving executable bits). Returns `true` if zstd compression was applied.
pub fn pack_paths_to_tar_with_compression(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
    out_tar: &Path,
    compression: CompressionMode,
    compress_level: i32,
) -> Result<bool, ClientError> {
    let resolved = resolve_tar_inputs(base_dir, inputs)?;
    let use_zstd = should_compress_tar_entries(&resolved, compression);
    let out_file = std::fs::File::create(out_tar)?;
    write_resolved_paths_to_stream(&resolved, out_file, use_zstd, compress_level)?;
    Ok(use_zstd)
}

fn create_sibling_staging_dir(dest_dir: &Path) -> Result<StagingDirGuard, ClientError> {
    let parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let staging = parent.join(format!(".forge-artifact-staging-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&staging)?;
    Ok(StagingDirGuard::new(staging))
}

fn promote_staging_dir(staging_dir: &Path, dest_dir: &Path) -> Result<(), ClientError> {
    if std::fs::rename(staging_dir, dest_dir).is_ok() {
        return Ok(());
    }

    // If `dest_dir` already exists and is non-empty, atomically swap via a sibling backup dir
    // so `dest_dir` is never left half-written.
    let can_swap =
        dest_dir.file_name().is_some() && dest_dir != Path::new(".") && dest_dir != Path::new("/");
    if can_swap && dest_dir.exists() {
        let parent = dest_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let backup = parent.join(format!(".forge-artifact-backup-{}", Uuid::new_v4()));
        std::fs::rename(dest_dir, &backup)?;
        match std::fs::rename(staging_dir, dest_dir) {
            Ok(()) => {
                let _ = std::fs::remove_dir_all(&backup);
                return Ok(());
            }
            Err(e) => {
                let _ = std::fs::rename(&backup, dest_dir);
                return Err(e.into());
            }
        }
    }

    // Fallback (e.g. `dest_dir == "."`): move top-level entries from staging into `dest_dir`.
    std::fs::create_dir_all(dest_dir)?;
    for entry in std::fs::read_dir(staging_dir)? {
        let entry = entry?;
        let target = dest_dir.join(entry.file_name());
        if target.exists() {
            if target.is_dir() {
                std::fs::remove_dir_all(&target)?;
            } else {
                std::fs::remove_file(&target)?;
            }
        }
        std::fs::rename(entry.path(), &target)?;
    }
    let _ = std::fs::remove_dir_all(staging_dir);
    Ok(())
}

fn sanitize_tar_rel_path(raw: &Path) -> Result<PathBuf, ClientError> {
    if raw.is_absolute() {
        return Err(ClientError::InvalidPath(format!(
            "tar archive contains absolute path: {}",
            raw.display()
        )));
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ClientError::InvalidPath(format!(
                    "tar archive contains path traversal '..': {}",
                    raw.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ClientError::InvalidPath(format!(
                    "tar archive contains rooted path: {}",
                    raw.display()
                )));
            }
        }
    }
    Ok(clean)
}

fn validate_symlink_within_root(entry_rel: &Path, link_target: &Path) -> Result<(), ClientError> {
    if link_target.is_absolute() {
        return Err(ClientError::InvalidPath(format!(
            "tar symlink '{}' points to absolute path '{}'",
            entry_rel.display(),
            link_target.display()
        )));
    }
    let mut depth: isize = entry_rel
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count() as isize
        })
        .unwrap_or(0);
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(ClientError::InvalidPath(format!(
                        "tar symlink '{}' escapes extraction root via '{}'",
                        entry_rel.display(),
                        link_target.display()
                    )));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ClientError::InvalidPath(format!(
                    "tar symlink '{}' has rooted target '{}'",
                    entry_rel.display(),
                    link_target.display()
                )));
            }
        }
    }
    Ok(())
}

fn ensure_no_symlink_ancestors(root: &Path, rel: &Path) -> Result<(), ClientError> {
    let mut cur = root.to_path_buf();
    if let Some(parent) = rel.parent() {
        for comp in parent.components() {
            if let Component::Normal(seg) = comp {
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        return Err(ClientError::InvalidPath(format!(
                            "tar entry '{}' traverses through symlink '{}'",
                            rel.display(),
                            cur.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

struct PrefixedReader<R> {
    prefix: [u8; 4],
    prefix_pos: usize,
    prefix_len: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    fn new(prefix: [u8; 4], prefix_len: usize, inner: R) -> Self {
        Self {
            prefix,
            prefix_pos: 0,
            prefix_len,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.prefix_pos < self.prefix_len {
            let avail = self.prefix_len - self.prefix_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.prefix_pos..self.prefix_pos + n]);
            self.prefix_pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

fn read_magic_prefix<R: Read>(reader: &mut R) -> std::io::Result<([u8; 4], usize)> {
    let mut prefix = [0u8; 4];
    let mut filled = 0usize;
    while filled < prefix.len() {
        match reader.read(&mut prefix[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((prefix, filled))
}

/// Strictly unpack a tar (or transparently zstd-compressed tar) stream into `dest_dir`,
/// rejecting `..`, absolute paths, symlinks escaping `dest_dir`, symlink-directory traversals,
/// and device/FIFO entries while preserving executable file permissions.
///
/// Sniffs the first 4 bytes of `reader`: if they match the Zstandard frame magic
/// (`0x28 0xB5 0x2F 0xFD`), wraps the stream in `zstd::stream::read::Decoder` before unpacking;
/// otherwise unpacks the raw tar stream directly.
pub fn unpack_tar_strict<R: Read>(mut reader: R, dest_dir: &Path) -> Result<(), ClientError> {
    let (prefix, filled) = read_magic_prefix(&mut reader)?;
    let prefixed = PrefixedReader::new(prefix, filled, reader);
    if filled == ZSTD_MAGIC.len() && prefix == ZSTD_MAGIC {
        debug!("detected zstd frame magic (28 B5 2F FD); streaming through zstd decoder");
        let mut decoder = zstd::stream::read::Decoder::new(prefixed)?;
        unpack_tar_entries(&mut decoder, dest_dir)?;
        // Drain any trailing tar padding and zstd frame epilogue/checksum so zstd verifies
        // frame integrity and consumes the compressed stream cleanly to EOF.
        std::io::copy(&mut decoder, &mut std::io::sink())?;
        Ok(())
    } else {
        unpack_tar_entries(prefixed, dest_dir)
    }
}

fn unpack_tar_entries<R: Read>(reader: R, dest_dir: &Path) -> Result<(), ClientError> {
    let mut archive = tar::Archive::new(reader);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let entry_type = entry.header().entry_type();
        let mode = entry.header().mode().ok();
        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_tar_rel_path(&raw_path)?;

        if rel.as_os_str().is_empty() {
            if entry_type.is_dir() {
                continue;
            }
            return Err(ClientError::InvalidPath(
                "tar archive contains non-directory entry with empty path".to_string(),
            ));
        }

        ensure_no_symlink_ancestors(dest_dir, &rel)?;
        let target = dest_dir.join(&rel);

        if entry_type.is_dir() {
            std::fs::create_dir_all(&target)?;
            #[cfg(unix)]
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt;
                // Keep owner rwx bits so nested files inside the dir can still be unpacked.
                let perm = std::fs::Permissions::from_mode((m & 0o777) | 0o700);
                let _ = std::fs::set_permissions(&target, perm);
            }
        } else if entry_type.is_file() {
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            if let Ok(meta) = std::fs::symlink_metadata(&target) {
                if meta.file_type().is_symlink() {
                    return Err(ClientError::InvalidPath(format!(
                        "tar file entry '{}' collides with existing symlink",
                        rel.display()
                    )));
                }
            }
            let mut out = std::fs::File::create(&target)?;
            std::io::copy(&mut entry, &mut out)?;
            out.flush()?;
            #[cfg(unix)]
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt;
                let perm = std::fs::Permissions::from_mode(m & 0o777);
                std::fs::set_permissions(&target, perm)?;
            }
        } else if entry_type.is_symlink() {
            let link_target = entry
                .link_name()?
                .ok_or_else(|| {
                    ClientError::InvalidPath(format!(
                        "tar symlink '{}' missing link target",
                        rel.display()
                    ))
                })?
                .into_owned();
            validate_symlink_within_root(&rel, &link_target)?;
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&link_target, &target)?;
            }
            #[cfg(not(unix))]
            {
                return Err(ClientError::InvalidPath(
                    "symlinks not supported on this platform".to_string(),
                ));
            }
        } else if entry_type.is_hard_link() {
            let link_target = entry
                .link_name()?
                .ok_or_else(|| {
                    ClientError::InvalidPath(format!(
                        "tar hard link '{}' missing link target",
                        rel.display()
                    ))
                })?
                .into_owned();
            let clean_link = sanitize_tar_rel_path(&link_target)?;
            if clean_link.as_os_str().is_empty() {
                return Err(ClientError::InvalidPath(format!(
                    "tar hard link '{}' has empty target",
                    rel.display()
                )));
            }
            ensure_no_symlink_ancestors(dest_dir, &clean_link)?;
            let src = dest_dir.join(&clean_link);
            if let Ok(meta) = std::fs::symlink_metadata(&src) {
                if meta.file_type().is_symlink() {
                    return Err(ClientError::InvalidPath(format!(
                        "tar hard link '{}' targets a symlink",
                        rel.display()
                    )));
                }
            }
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::hard_link(&src, &target)?;
        } else if entry_type.is_pax_global_extensions()
            || entry_type.is_pax_local_extensions()
            || entry_type.is_gnu_longname()
            || entry_type.is_gnu_longlink()
        {
            continue;
        } else {
            return Err(ClientError::InvalidPath(format!(
                "tar archive contains disallowed entry type {:?} at '{}'",
                entry_type,
                rel.display()
            )));
        }
    }
    Ok(())
}

/// Extract a `.tar` or zstd-compressed `.tar.zst` archive atomically into `dest_dir` via a
/// sibling staging directory (auto-detecting zstd frame magic, strictly rejecting path traversal
/// entries, and preserving executable permissions).
pub fn extract_tar_atomic(tar_path: &Path, dest_dir: &Path) -> Result<(), ClientError> {
    let mut staging_guard = create_sibling_staging_dir(dest_dir)?;
    let file = std::fs::File::open(tar_path)?;
    unpack_tar_strict(file, staging_guard.path())?;
    promote_staging_dir(staging_guard.path(), dest_dir)?;
    staging_guard.disarm();
    Ok(())
}

fn is_direct_r2_inflight_conflict(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("directly to r2") || lower.contains("retry once ready")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_tar_entries(tar_path: &Path) -> Vec<String> {
        let file = std::fs::File::open(tar_path).unwrap();
        let mut archive = tar::Archive::new(file);
        let mut names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    struct CwdGuard(PathBuf);

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    #[test]
    fn pack_paths_to_tar_handles_base_dir_prefixed_and_relative_inputs_identically() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(dist.join("package")).unwrap();
        std::fs::write(dist.join("package/soldr"), b"binary-bytes").unwrap();
        std::fs::write(dist.join("tests.tar.zst"), b"archive-bytes").unwrap();

        let prev = std::env::current_dir().unwrap();
        let _guard = CwdGuard(prev);
        std::env::set_current_dir(tmp.path()).unwrap();

        // 1. --base-dir dist --path dist/package --path dist/tests.tar.zst
        let tar_prefixed = tmp.path().join("prefixed.tar");
        pack_paths_to_tar(
            Some(Path::new("dist")),
            &[
                PathBuf::from("dist/package"),
                PathBuf::from("dist/tests.tar.zst"),
            ],
            &tar_prefixed,
        )
        .unwrap();

        // 2. --base-dir dist --path package --path tests.tar.zst
        let tar_relative = tmp.path().join("relative.tar");
        pack_paths_to_tar(
            Some(Path::new("dist")),
            &[PathBuf::from("package"), PathBuf::from("tests.tar.zst")],
            &tar_relative,
        )
        .unwrap();

        // 3. --base-dir ./dist --path dist/package --path dist/tests.tar.zst (canonicalized strip_prefix)
        let tar_dotslash = tmp.path().join("dotslash.tar");
        pack_paths_to_tar(
            Some(Path::new("./dist")),
            &[
                PathBuf::from("dist/package"),
                PathBuf::from("dist/tests.tar.zst"),
            ],
            &tar_dotslash,
        )
        .unwrap();

        let entries_prefixed = list_tar_entries(&tar_prefixed);
        let entries_relative = list_tar_entries(&tar_relative);
        let entries_dotslash = list_tar_entries(&tar_dotslash);

        assert_eq!(entries_prefixed, entries_relative);
        assert_eq!(entries_prefixed, entries_dotslash);
        assert!(entries_prefixed.contains(&"package/soldr".to_string()));
        assert!(entries_prefixed.contains(&"tests.tar.zst".to_string()));
    }

    fn build_raw_tar_with_header_path(raw_name: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..raw_name.len()].copy_from_slice(raw_name);
        // mode 0644
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_octal = format!("{:011o}\0", payload.len());
        header[124..136].copy_from_slice(size_octal.as_bytes());
        header[136..148].copy_from_slice(b"00000000000\0");
        // checksum placeholder spaces
        header[148..156].copy_from_slice(b"        ");
        // typeflag regular file '0'
        header[156] = b'0';
        // ustar magic
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let cksum: u32 = header.iter().map(|&b| b as u32).sum();
        let cksum_str = format!("{cksum:06o}\0 ");
        header[148..156].copy_from_slice(cksum_str.as_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&header);
        out.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        out.resize(out.len() + pad, 0);
        // EOF two zero blocks
        out.resize(out.len() + 1024, 0);
        out
    }

    #[test]
    fn unpack_tar_strict_rejects_traversal_absolute_and_escaping_symlinks() {
        let tmp = tempfile::TempDir::new().unwrap();

        // 1. `../escape.txt` rejected
        let evil_parent = build_raw_tar_with_header_path(b"../escape.txt", b"pwned");
        let out1 = tmp.path().join("out1");
        let err = unpack_tar_strict(&evil_parent[..], &out1).unwrap_err();
        assert!(matches!(err, ClientError::InvalidPath(_)), "got {err:?}");
        assert!(!tmp.path().join("escape.txt").exists());

        // 2. `/etc/evil` rejected
        let evil_abs = build_raw_tar_with_header_path(b"/etc/evil", b"pwned");
        let out2 = tmp.path().join("out2");
        let err = unpack_tar_strict(&evil_abs[..], &out2).unwrap_err();
        assert!(matches!(err, ClientError::InvalidPath(_)), "got {err:?}");

        // 3. Symlink escaping root rejected
        let mut sym_tar = Vec::new();
        {
            let mut b = tar::Builder::new(&mut sym_tar);
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "sub/escape", "../../outside")
                .unwrap();
            b.finish().unwrap();
        }
        let out3 = tmp.path().join("out3");
        std::fs::create_dir_all(&out3).unwrap();
        let err = unpack_tar_strict(&sym_tar[..], &out3).unwrap_err();
        assert!(matches!(err, ClientError::InvalidPath(_)), "got {err:?}");
    }

    #[cfg(unix)]
    #[test]
    fn unpack_tar_strict_preserves_executable_bits_and_safe_symlinks() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(src.join("bin")).unwrap();
        let exe = src.join("bin/tool");
        std::fs::write(&exe, b"#!/bin/sh\necho hi\n").unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("tool", src.join("bin/tool-alias")).unwrap();

        let tar_path = tmp.path().join("safe.tar");
        pack_paths_to_tar(Some(&src), &[src.join("bin")], &tar_path).unwrap();

        let out = tmp.path().join("extracted");
        extract_tar_atomic(&tar_path, &out).unwrap();
        let mode = std::fs::metadata(out.join("bin/tool"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        assert_eq!(
            std::fs::read_link(out.join("bin/tool-alias")).unwrap(),
            PathBuf::from("tool")
        );
    }

    #[test]
    fn compression_mode_parsing_and_auto_detection() {
        assert_eq!(
            "none".parse::<CompressionMode>().unwrap(),
            CompressionMode::None
        );
        assert_eq!(
            "auto".parse::<CompressionMode>().unwrap(),
            CompressionMode::Auto
        );
        assert_eq!(
            "zstd".parse::<CompressionMode>().unwrap(),
            CompressionMode::Zstd
        );
        assert_eq!(
            "ZST".parse::<CompressionMode>().unwrap(),
            CompressionMode::Zstd
        );
        assert!("gzip".parse::<CompressionMode>().is_err());

        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path();

        // Already-compressed files by extension.
        let zst_file = dir.join("tests.tar.zst");
        std::fs::write(&zst_file, b"already-zst-by-ext").unwrap();
        let gz_file = dir.join("logs.tar.gz");
        std::fs::write(&gz_file, b"already-gz-by-ext").unwrap();
        let compressed_dir = dir.join("only-compressed");
        std::fs::create_dir_all(&compressed_dir).unwrap();
        std::fs::write(compressed_dir.join("a.tar.zst"), b"zst").unwrap();
        std::fs::write(compressed_dir.join("b.zip"), b"zip").unwrap();
        std::fs::write(compressed_dir.join("c.png"), b"png").unwrap();

        // Already-compressed files detected by magic bytes (no compressed extension).
        let zstd_magic_file = dir.join("opaque-zstd.bin");
        std::fs::write(&zstd_magic_file, [0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x01]).unwrap();
        let gzip_magic_file = dir.join("opaque-gzip.dat");
        std::fs::write(&gzip_magic_file, [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00]).unwrap();

        // Uncompressed raw binary/text directory.
        let raw_dir = dir.join("raw-dist");
        std::fs::create_dir_all(raw_dir.join("bin")).unwrap();
        std::fs::write(raw_dir.join("bin/soldr"), b"\x7fELFraw-binary-payload").unwrap();

        // Mixed directory: one compressed file + one raw binary.
        let mixed_dir = dir.join("mixed-dist");
        std::fs::create_dir_all(&mixed_dir).unwrap();
        std::fs::write(mixed_dir.join("tests.tar.zst"), b"zst").unwrap();
        std::fs::write(mixed_dir.join("soldr"), b"\x7fELFraw-binary").unwrap();

        // Empty directory.
        let empty_dir = dir.join("empty-dir");
        std::fs::create_dir_all(&empty_dir).unwrap();

        // Mode::None always bypasses; Mode::Zstd always compresses.
        assert!(!should_compress_paths(
            Some(dir),
            std::slice::from_ref(&raw_dir),
            CompressionMode::None
        )
        .unwrap());
        assert!(should_compress_paths(
            Some(dir),
            std::slice::from_ref(&zst_file),
            CompressionMode::Zstd
        )
        .unwrap());

        // Mode::Auto bypasses when ALL regular files are already compressed (ext or magic).
        assert!(!should_compress_paths(
            Some(dir),
            std::slice::from_ref(&zst_file),
            CompressionMode::Auto
        )
        .unwrap());
        assert!(
            !should_compress_paths(Some(dir), &[zst_file, gz_file], CompressionMode::Auto).unwrap()
        );
        assert!(
            !should_compress_paths(Some(dir), &[compressed_dir], CompressionMode::Auto).unwrap()
        );
        assert!(!should_compress_paths(
            Some(dir),
            &[zstd_magic_file, gzip_magic_file],
            CompressionMode::Auto
        )
        .unwrap());
        assert!(!should_compress_paths(Some(dir), &[empty_dir], CompressionMode::Auto).unwrap());

        // Mode::Auto enables streaming zstd when any regular file is uncompressed.
        assert!(should_compress_paths(Some(dir), &[raw_dir], CompressionMode::Auto).unwrap());
        assert!(should_compress_paths(Some(dir), &[mixed_dir], CompressionMode::Auto).unwrap());
    }

    struct OneByteReader<R>(R);

    impl<R: Read> Read for OneByteReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if buf.is_empty() {
                return Ok(0);
            }
            self.0.read(&mut buf[..1])
        }
    }

    #[test]
    fn pack_and_unpack_zstd_transparent_magic_detection_and_security() {
        let tmp = tempfile::TempDir::new().unwrap();
        let src = tmp.path().join("src");
        std::fs::create_dir_all(src.join("bin")).unwrap();
        let payload: Vec<u8> = b"forge-ci-compressible-binary-segment-0123456789\n"
            .iter()
            .copied()
            .cycle()
            .take(128 * 1024)
            .collect();
        let exe = src.join("bin/tool");
        std::fs::write(&exe, &payload).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::os::unix::fs::symlink("tool", src.join("bin/tool-alias")).unwrap();
        }

        let raw_tar = tmp.path().join("bundle.tar");
        let used_raw = pack_paths_to_tar_with_compression(
            Some(&src),
            &[src.join("bin")],
            &raw_tar,
            CompressionMode::None,
            DEFAULT_ZSTD_LEVEL,
        )
        .unwrap();
        assert!(!used_raw);

        let zst_tar = tmp.path().join("bundle.tar.zst");
        let used_zst = pack_paths_to_tar_with_compression(
            Some(&src),
            &[src.join("bin")],
            &zst_tar,
            CompressionMode::Zstd,
            DEFAULT_ZSTD_LEVEL,
        )
        .unwrap();
        assert!(used_zst);

        let raw_bytes = std::fs::read(&raw_tar).unwrap();
        let zst_bytes = std::fs::read(&zst_tar).unwrap();
        assert!(!raw_bytes.starts_with(&ZSTD_MAGIC));
        assert!(zst_bytes.starts_with(&ZSTD_MAGIC));
        assert!(
            zst_bytes.len() * 10 < raw_bytes.len(),
            "expected zstd archive ({}) to be >10x smaller than raw tar ({})",
            zst_bytes.len(),
            raw_bytes.len()
        );

        // Extract BOTH raw tar and zstd tar via the same transparent `extract_tar_atomic`.
        let out_raw = tmp.path().join("out-raw");
        let out_zst = tmp.path().join("out-zst");
        extract_tar_atomic(&raw_tar, &out_raw).unwrap();
        extract_tar_atomic(&zst_tar, &out_zst).unwrap();
        assert_eq!(std::fs::read(out_raw.join("bin/tool")).unwrap(), payload);
        assert_eq!(std::fs::read(out_zst.join("bin/tool")).unwrap(), payload);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(out_zst.join("bin/tool"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o755);
            assert_eq!(
                std::fs::read_link(out_zst.join("bin/tool-alias")).unwrap(),
                PathBuf::from("tool")
            );
        }

        // Verify 1-byte-at-a-time fragmented reads still detect the 4-byte zstd magic cleanly.
        let out_trickle = tmp.path().join("out-trickle");
        std::fs::create_dir_all(&out_trickle).unwrap();
        unpack_tar_strict(OneByteReader(&zst_bytes[..]), &out_trickle).unwrap();
        assert_eq!(
            std::fs::read(out_trickle.join("bin/tool")).unwrap(),
            payload
        );

        // Verify path traversal inside a zstd-compressed tar is STILL strictly rejected.
        let evil_tar = build_raw_tar_with_header_path(b"../escape.txt", b"pwned");
        let evil_zst = zstd::stream::encode_all(&evil_tar[..], DEFAULT_ZSTD_LEVEL).unwrap();
        assert!(evil_zst.starts_with(&ZSTD_MAGIC));
        let out_evil = tmp.path().join("out-evil");
        std::fs::create_dir_all(&out_evil).unwrap();
        let err = unpack_tar_strict(&evil_zst[..], &out_evil).unwrap_err();
        assert!(matches!(err, ClientError::InvalidPath(_)), "got {err:?}");
        assert!(!tmp.path().join("escape.txt").exists());

        // Verify truncated zstd stream returns an error rather than silently succeeding.
        let truncated = &zst_bytes[..zst_bytes.len() / 2];
        let out_trunc = tmp.path().join("out-trunc");
        std::fs::create_dir_all(&out_trunc).unwrap();
        assert!(unpack_tar_strict(truncated, &out_trunc).is_err());
    }

    #[test]
    fn make_fetch_part_path_produces_unique_sibling_hidden_paths() {
        let dir = Path::new("/tmp/v0.5.0/out");
        let p_tar_1 = make_fetch_part_path(&dir.join("foo.tar"));
        let p_tar_2 = make_fetch_part_path(&dir.join("foo.tar"));
        let p_bin = make_fetch_part_path(&dir.join("foo.bin"));
        let p_noext = make_fetch_part_path(&dir.join("soldr"));

        assert_eq!(p_tar_1.parent(), Some(dir));
        assert_eq!(p_bin.parent(), Some(dir));
        assert_eq!(p_noext.parent(), Some(dir));
        assert_ne!(p_tar_1, p_tar_2);
        assert_ne!(p_tar_1, p_bin);

        let n_tar = p_tar_1.file_name().unwrap().to_str().unwrap();
        let n_bin = p_bin.file_name().unwrap().to_str().unwrap();
        let n_noext = p_noext.file_name().unwrap().to_str().unwrap();
        assert!(n_tar.starts_with(".foo.tar.forge-part-"));
        assert!(n_bin.starts_with(".foo.bin.forge-part-"));
        assert!(n_noext.starts_with(".soldr.forge-part-"));
    }

    #[test]
    fn r2_get_retry_status_classification_matches_transient_vs_fatal() {
        for retryable in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert!(
                is_retryable_r2_get_status(retryable),
                "expected {retryable} to be retryable"
            );
        }
        for fatal in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
        ] {
            assert!(
                !is_retryable_r2_get_status(fatal),
                "expected {fatal} to fail fast"
            );
        }
    }

    #[test]
    fn direct_r2_inflight_conflict_classifier_matches_expected_bodies() {
        assert!(is_direct_r2_inflight_conflict(
            r#"{"error":"clud/123/bundle.tar is uploading directly to R2; retry once ready","code":"conflict"}"#
        ));
        assert!(is_direct_r2_inflight_conflict("retry once ready"));
        assert!(!is_direct_r2_inflight_conflict(
            r#"{"error":"key already committed with different digest","code":"conflict"}"#
        ));
    }
}
