use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::Bytes;
use forge_artifacts_core::{JanitorReport, LeaseResponse, SweepRequest, UploadCompleteResponse};
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::chunked::{upload_file_chunked, ChunkedUploadOptions, ChunkedUploadRequest};
use crate::daemon::{HandoffResponse, UploadPriority};

const TAR_STREAM_CHUNK_BYTES: usize = 64 * 1024;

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
    DirectUpload(UploadCompleteResponse),
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("temp file path present")
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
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

pub struct ArtifactClient {
    base_url: String,
    token: Option<String>,
    http: Client,
    /// Separate client that does NOT send our Bearer token when following presigned R2 URLs!
    r2_http: Client,
    /// Fast-fail client (500ms connect timeout) for probing local runner daemon / LAN peer cache.
    local_http: Client,
    chunk_upload_opts: ChunkedUploadOptions,
}

impl ArtifactClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, ClientError> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let r2_http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let local_http = Client::builder()
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
            http,
            r2_http,
            local_http,
            chunk_upload_opts: ChunkedUploadOptions::default(),
        })
    }

    pub fn with_chunk_upload_options(mut self, opts: ChunkedUploadOptions) -> Self {
        self.chunk_upload_opts = opts;
        self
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

        let uploaded = self.upload_file_direct(key, src_path, ttl_secs).await?;
        Ok(HandoffOutcome::DirectUpload(uploaded))
    }

    /// Zero-temp-file streaming tar handoff: packs `paths` on the fly in a blocking writer thread
    /// directly into `PUT {daemon_url}/v1/handoff/{key}` (writing ZERO temporary `.tar` bytes to
    /// container `/tmp`). Falls back cleanly to packing & uploading directly to
    /// `artifacts.forge-ci.com` if `fallback_direct` is true and the daemon is unreachable.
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
        let resolved = resolve_tar_inputs(base_dir, paths)?;

        if let Some(durl) = daemon_url.filter(|s| !s.trim().is_empty()) {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(16);
            let entries_for_thread = resolved.clone();
            let err_tx = tx.clone();
            let writer_handle = tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
                let writer = ChannelTarWriter::new(tx);
                match write_resolved_paths_to_tar(&entries_for_thread, writer) {
                    Ok(mut w) => {
                        w.flush()?;
                        Ok(())
                    }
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
                .header("content-type", "application/x-tar")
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

        // Fallback (or no daemon configured): pack to temporary tar and upload directly.
        let tmp_tar = TempFileGuard::new(
            std::env::temp_dir().join(format!("forge-artifact-{}.tar", Uuid::new_v4())),
        );
        let tar_path = tmp_tar.path().to_path_buf();
        tokio::task::spawn_blocking(move || -> Result<(), ClientError> {
            let out_file = std::fs::File::create(&tar_path)?;
            let mut w = write_resolved_paths_to_tar(&resolved, out_file)?;
            w.flush()?;
            Ok(())
        })
        .await
        .map_err(|e| {
            ClientError::Io(std::io::Error::other(format!("tar pack join error: {e}")))
        })??;

        let uploaded = self
            .upload_file_direct(key, tmp_tar.path(), ttl_secs)
            .await?;
        Ok(HandoffOutcome::DirectUpload(uploaded))
    }

    /// Directly upload a local file using adaptive pipelined HTTP chunks
    /// (`POST /v1/upload-chunk/{key}` + `POST /v1/upload-complete/{key}`).
    pub async fn upload_file_direct(
        &self,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
    ) -> Result<UploadCompleteResponse, ClientError> {
        let (size, sha256) = compute_file_sha256(src_path).await?;
        let req = ChunkedUploadRequest {
            base_url: &self.base_url,
            token: self.token.as_deref(),
            key,
            file_path: src_path,
            size_bytes: size,
            sha256: &sha256,
            content_type: "application/octet-stream",
            ttl_secs,
            existing_upload_id: None,
        };

        let max_session_attempts = 3usize;
        let mut session_backoff = self.chunk_upload_opts.initial_chunk_backoff;
        for attempt in 1..=max_session_attempts {
            match upload_file_chunked(&self.http, &req, &self.chunk_upload_opts).await {
                Ok(resp) => return Ok(resp),
                Err(err) if err.is_retryable() && attempt < max_session_attempts => {
                    warn!(
                        key,
                        attempt,
                        error = %err.message(),
                        "direct chunked upload session failed transiently; re-registering from offset 0"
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

    /// Probe local daemon / peer LAN cache (`GET {daemon_url}/v1/local/{key}`) with a 500ms connect timeout.
    async fn probe_local_daemon(
        &self,
        daemon_url: &str,
        key: &str,
    ) -> Option<(reqwest::Response, Option<String>)> {
        let endpoint = format!(
            "{}/v1/local/{}",
            daemon_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        );
        match self.local_http.get(&endpoint).send().await {
            Ok(resp) if resp.status() == StatusCode::OK => {
                let header_sha = resp
                    .headers()
                    .get("x-artifact-sha256")
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                info!(key, endpoint = %endpoint, "hit local/LAN daemon artifact cache");
                Some((resp, header_sha))
            }
            Ok(resp) => {
                debug!(
                    key,
                    status = resp.status().as_u16(),
                    "local/LAN daemon cache miss; falling through to WAN"
                );
                None
            }
            Err(e) => {
                debug!(
                    key,
                    error = %e,
                    "local/LAN daemon unreachable; falling through to WAN"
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
        let lease_url = format!("{}/v1/lease/{}", self.base_url, key.trim_start_matches('/'));
        let deadline = Instant::now() + wait_for_registration;

        loop {
            let mut req = self.http.post(&lease_url);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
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
        let part_path = dest_path.with_extension("forge-part");

        // 1. Local / peer LAN cache fast-path.
        if let Some(durl) = opts.daemon_url.as_deref().filter(|s| !s.trim().is_empty()) {
            if let Some((resp, header_sha)) = self.probe_local_daemon(durl, key).await {
                let (written, actual_sha) = match write_response_to_file(resp, &part_path).await {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        return Err(e);
                    }
                };
                let verify_target = opts.expected_sha256.or(header_sha);
                if let Some(exp) = verify_target {
                    if exp != actual_sha {
                        let _ = tokio::fs::remove_file(&part_path).await;
                        return Err(ClientError::DigestMismatch {
                            expected: exp,
                            actual: actual_sha,
                        });
                    }
                }
                tokio::fs::rename(&part_path, dest_path).await?;
                return Ok(FetchResult {
                    key: key.to_string(),
                    mode: "local_lan".to_string(),
                    size_bytes: written,
                    sha256: actual_sha,
                    output_path: dest_path.to_path_buf(),
                });
            }
        }

        // 2. WAN lease protocol (`r2_direct` or `stream_lease`).
        let lease = self.acquire_lease(key, opts.wait_for_registration).await?;

        let (mode, expected_sha, total_written, actual_sha) = match lease {
            LeaseResponse::RedirectR2 { url, sha256, .. } => {
                info!(key, "fetching artifact directly from presigned R2 URL");
                let (written, got_sha) = self.download_url_to_file(&url, &part_path, false).await?;
                ("r2_direct".to_string(), sha256, written, got_sha)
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
                    .download_stream_with_resume(&full_url, &part_path, opts.max_stream_retries)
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
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(ClientError::DigestMismatch {
                    expected: exp,
                    actual: actual_sha,
                });
            }
        }

        tokio::fs::rename(&part_path, dest_path).await?;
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
        if let Some(durl) = opts.daemon_url.as_deref().filter(|s| !s.trim().is_empty()) {
            if let Some((resp, header_sha)) = self.probe_local_daemon(durl, key).await {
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
        }

        // 2. WAN lease protocol (`r2_direct` or `stream_lease`).
        let lease = self.acquire_lease(key, opts.wait_for_registration).await?;
        match lease {
            LeaseResponse::RedirectR2 { url, sha256, .. } => {
                info!(
                    key,
                    "streaming extract directly from presigned R2 URL (zero temp tar)"
                );
                let resp = self
                    .r2_http
                    .get(&url)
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
                let expected = opts.expected_sha256.or(sha256);
                let (written, actual_sha) = self
                    .stream_response_extract_verified(resp, dest_dir, expected)
                    .await?;
                Ok(FetchResult {
                    key: key.to_string(),
                    mode: "r2_direct".to_string(),
                    size_bytes: written,
                    sha256: actual_sha,
                    output_path: dest_dir.to_path_buf(),
                })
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
                            .r2_http
                            .get(&loc)
                            .send()
                            .await
                            .map_err(|e| ClientError::Http(e.to_string()))?;
                        let r2_st = r2_resp.status();
                        if !r2_st.is_success() {
                            let body = r2_resp.text().await.unwrap_or_default();
                            return Err(ClientError::ServerStatus {
                                status: r2_st.as_u16(),
                                body,
                            });
                        }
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

    async fn head_sha256(&self, key: &str) -> Option<String> {
        let url = format!(
            "{}/v1/artifacts/{}",
            self.base_url,
            key.trim_start_matches('/')
        );
        let mut req = self.http.head(&url);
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
        let client = if use_auth { &self.http } else { &self.r2_http };
        let mut req = client.get(url);
        if use_auth {
            if let Some(ref tok) = self.token {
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
        write_response_to_file(resp, part_path).await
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

/// Bundle one or more files/directories into an uncompressed tar archive (preserving executable bits).
/// Avoids wasting CPU re-compressing already-zstd-compressed `.tar.zst` archives.
pub fn pack_paths_to_tar(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
    out_tar: &Path,
) -> Result<(), ClientError> {
    let resolved = resolve_tar_inputs(base_dir, inputs)?;
    let out_file = std::fs::File::create(out_tar)?;
    let mut w = write_resolved_paths_to_tar(&resolved, out_file)?;
    w.flush()?;
    Ok(())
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

/// Strictly unpack a tar stream into `dest_dir`, rejecting `..`, absolute paths, symlinks
/// escaping `dest_dir`, symlink-directory traversals, and device/FIFO entries while preserving
/// executable file permissions.
pub fn unpack_tar_strict<R: Read>(reader: R, dest_dir: &Path) -> Result<(), ClientError> {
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

/// Extract a `.tar` archive atomically into `dest_dir` via a sibling staging directory
/// (strictly rejecting path traversal entries and preserving executable permissions).
pub fn extract_tar_atomic(tar_path: &Path, dest_dir: &Path) -> Result<(), ClientError> {
    let mut staging_guard = create_sibling_staging_dir(dest_dir)?;
    let file = std::fs::File::open(tar_path)?;
    unpack_tar_strict(file, staging_guard.path())?;
    promote_staging_dir(staging_guard.path(), dest_dir)?;
    staging_guard.disarm();
    Ok(())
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
}
