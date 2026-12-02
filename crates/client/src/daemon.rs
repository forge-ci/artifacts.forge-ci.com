use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use forge_artifacts_core::{validate_artifact_key, RegisterRequest, RegisterResponse};
use http_body_util::BodyExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{RwLock, Semaphore};
use tokio_util::io::ReaderStream;
use tracing::{error, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Upstream `artifacts.forge-ci.com` base URL.
    pub upstream_url: String,
    /// Bearer upload token for `artifacts.forge-ci.com`.
    pub upload_token: String,
    /// Local spool directory for pending/in-flight artifact blobs and job manifests.
    pub spool_dir: PathBuf,
    /// Maximum concurrent WAN uploads per runner host (prevents uplink thrashing).
    pub max_concurrent_uploads: usize,
    /// Hard cap on local spool disk usage.
    pub max_local_spool_bytes: u64,
    /// Maximum upload retry attempts on transient errors.
    pub max_retries: usize,
    /// Initial retry backoff duration (doubles per attempt, capped at 30s).
    pub initial_retry_backoff: Duration,
    /// Optional artificial per-chunk delay for testing slow/trickle uploads.
    pub test_chunk_delay: Option<Duration>,
    /// Allow legacy filesystem-path handoff (`POST /handoff`). Disabled by default when bound to
    /// non-loopback addresses (e.g. `docker0`) to prevent cross-container host file exfiltration.
    pub allow_path_handoff: bool,
}

impl DaemonConfig {
    pub fn new(
        upstream_url: impl Into<String>,
        upload_token: impl Into<String>,
        spool_dir: PathBuf,
    ) -> Self {
        Self {
            upstream_url: upstream_url.into().trim_end_matches('/').to_string(),
            upload_token: upload_token.into(),
            spool_dir,
            max_concurrent_uploads: 3,
            max_local_spool_bytes: 20 * 1024 * 1024 * 1024, // 20 GiB
            max_retries: 8,
            initial_retry_backoff: Duration::from_secs(1),
            test_chunk_delay: None,
            allow_path_handoff: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Uploading,
    Completed,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobRecord {
    pub job_id: String,
    pub key: String,
    pub blob_path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub content_type: String,
    pub ttl_secs: Option<u64>,
    pub upload_id: Option<String>,
    pub status: JobStatus,
    pub attempts: usize,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRequest {
    pub key: String,
    pub src_path: PathBuf,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub content_type: Option<String>,
    /// If true, attempt atomic rename into local spool before falling back to copy.
    #[serde(default)]
    pub move_source: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffResponse {
    pub job_id: String,
    pub key: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub registered: bool,
    pub upload_id: Option<String>,
    pub status: JobStatus,
}

#[derive(Clone)]
pub struct DaemonState {
    pub config: Arc<DaemonConfig>,
    pub http: Client,
    pub jobs: Arc<RwLock<HashMap<String, JobRecord>>>,
    pub sem: Arc<Semaphore>,
    in_flight_bytes: Arc<AtomicU64>,
}

struct InFlightBytesGuard {
    counter: Arc<AtomicU64>,
    tracked: u64,
}

impl InFlightBytesGuard {
    fn new(counter: Arc<AtomicU64>) -> Self {
        Self {
            counter,
            tracked: 0,
        }
    }

    fn add(&mut self, n: u64) {
        self.counter.fetch_add(n, Ordering::Relaxed);
        self.tracked = self.tracked.saturating_add(n);
    }
}

impl Drop for InFlightBytesGuard {
    fn drop(&mut self) {
        if self.tracked > 0 {
            let mut cur = self.counter.load(Ordering::Relaxed);
            while let Err(next) = self.counter.compare_exchange_weak(
                cur,
                cur.saturating_sub(self.tracked),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                cur = next;
            }
        }
    }
}

struct StagedBlob {
    job_id: String,
    key: String,
    blob_path: PathBuf,
    size_bytes: u64,
    sha256: String,
    ttl_secs: Option<u64>,
    content_type: String,
}

impl DaemonState {
    pub async fn new(config: DaemonConfig) -> Result<Self, std::io::Error> {
        tokio::fs::create_dir_all(&config.spool_dir).await?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .build()
            .expect("reqwest client");
        let sem = Arc::new(Semaphore::new(config.max_concurrent_uploads.max(1)));
        let state = Self {
            config: Arc::new(config),
            http,
            jobs: Arc::new(RwLock::new(HashMap::new())),
            sem,
            in_flight_bytes: Arc::new(AtomicU64::new(0)),
        };
        state.recover_persisted_jobs().await?;
        Ok(state)
    }

    /// Reload any unfinished `.job.json` manifests from disk after a daemon restart and re-enqueue them.
    async fn recover_persisted_jobs(&self) -> Result<(), std::io::Error> {
        let mut rd = tokio::fs::read_dir(&self.config.spool_dir).await?;
        while let Some(ent) = rd.next_entry().await? {
            let path = ent.path();
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if name.ends_with(".job.json") {
                    if let Ok(bytes) = tokio::fs::read(&path).await {
                        match serde_json::from_slice::<JobRecord>(&bytes) {
                            Ok(mut rec) => {
                                if rec.blob_path.exists()
                                    && matches!(
                                        rec.status,
                                        JobStatus::Queued | JobStatus::Uploading
                                    )
                                {
                                    rec.status = JobStatus::Queued;
                                    rec.upload_id = None; // Fresh upload session on recovery.
                                    let job_id = rec.job_id.clone();
                                    info!(job_id = %job_id, key = %rec.key, "recovered pending upload job from spool");
                                    self.jobs.write().await.insert(job_id.clone(), rec);
                                    self.spawn_worker(job_id);
                                } else {
                                    let _ = tokio::fs::remove_file(&path).await;
                                    let _ = tokio::fs::remove_file(&rec.blob_path).await;
                                }
                            }
                            Err(e) => {
                                warn!(path = %path.display(), error = %e, "removing corrupt job manifest");
                                let _ = tokio::fs::remove_file(&path).await;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn manifest_path(&self, job_id: &str) -> PathBuf {
        self.config.spool_dir.join(format!("{job_id}.job.json"))
    }

    async fn persist_job(&self, rec: &JobRecord) -> Result<(), std::io::Error> {
        let final_path = self.manifest_path(&rec.job_id);
        let tmp_path = self
            .config
            .spool_dir
            .join(format!("{}.job.tmp", rec.job_id));
        let bytes = serde_json::to_vec_pretty(rec).expect("serialize job");
        tokio::fs::write(&tmp_path, &bytes).await?;
        tokio::fs::rename(&tmp_path, &final_path).await?;
        Ok(())
    }

    async fn current_spool_bytes(&self) -> u64 {
        let map = self.jobs.read().await;
        let queued: u64 = map
            .values()
            .filter(|j| matches!(j.status, JobStatus::Queued | JobStatus::Uploading))
            .map(|j| j.size_bytes)
            .sum();
        queued.saturating_add(self.in_flight_bytes.load(Ordering::Relaxed))
    }

    async fn enqueue_staged_blob(
        &self,
        staged: StagedBlob,
    ) -> Result<HandoffResponse, (StatusCode, String)> {
        let StagedBlob {
            job_id,
            key,
            blob_path,
            size_bytes,
            sha256,
            ttl_secs,
            content_type,
        } = staged;
        // Immediately register with `artifacts.forge-ci.com` so downstream runners can connect
        // and stall on the stream the instant the build job exits!
        let reg_res = self
            .try_register(&key, size_bytes, &sha256, ttl_secs, &content_type)
            .await;
        let (registered, upload_id) = match reg_res {
            Ok(resp) => (true, Some(resp.upload_id)),
            Err(err) => {
                warn!(key = %key, error = %err, "initial register failed; will retry in background");
                (false, None)
            }
        };

        let now = Utc::now();
        let rec = JobRecord {
            job_id: job_id.clone(),
            key: key.clone(),
            blob_path: blob_path.clone(),
            size_bytes,
            sha256: sha256.clone(),
            content_type,
            ttl_secs,
            upload_id: upload_id.clone(),
            status: JobStatus::Queued,
            attempts: 0,
            last_error: None,
            created_at: now,
            updated_at: now,
        };
        if let Err(e) = self.persist_job(&rec).await {
            let _ = tokio::fs::remove_file(&blob_path).await;
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("persist failed: {e}"),
            ));
        }
        self.jobs.write().await.insert(job_id.clone(), rec);
        self.spawn_worker(job_id.clone());

        Ok(HandoffResponse {
            job_id,
            key,
            size_bytes,
            sha256,
            registered,
            upload_id,
            status: JobStatus::Queued,
        })
    }

    /// Stage `src_path` into local spool, register with upstream immediately, persist job, and spawn background worker.
    pub async fn accept_handoff(
        &self,
        req: HandoffRequest,
    ) -> Result<HandoffResponse, (StatusCode, String)> {
        if !self.config.allow_path_handoff {
            return Err((
                StatusCode::FORBIDDEN,
                "path-based POST /handoff is disabled on this daemon; stream via PUT /v1/handoff/{key}"
                    .to_string(),
            ));
        }
        let key = validate_artifact_key(&req.key)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        let meta = tokio::fs::metadata(&req.src_path).await.map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("cannot stat {}: {e}", req.src_path.display()),
            )
        })?;
        if !meta.is_file() {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("{} is not a regular file", req.src_path.display()),
            ));
        }

        let current_bytes = self.current_spool_bytes().await;
        if current_bytes.saturating_add(meta.len()) > self.config.max_local_spool_bytes {
            return Err((
                StatusCode::INSUFFICIENT_STORAGE,
                format!(
                    "local spool budget exceeded ({current_bytes} + {} > {})",
                    meta.len(),
                    self.config.max_local_spool_bytes
                ),
            ));
        }

        let job_id = Uuid::new_v4().to_string();
        let blob_path = self.config.spool_dir.join(format!("{job_id}.blob"));
        let (size_bytes, sha256) = stage_and_hash(&req.src_path, &blob_path, req.move_source)
            .await
            .map_err(|e| {
                let _ = std::fs::remove_file(&blob_path);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("stage failed: {e}"),
                )
            })?;

        let content_type = req
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_string());

        self.enqueue_staged_blob(StagedBlob {
            job_id,
            key,
            blob_path,
            size_bytes,
            sha256,
            ttl_secs: req.ttl_secs,
            content_type,
        })
        .await
    }

    /// Stream an HTTP request body directly into `spool_dir/{job_id}.blob` while hashing SHA-256
    /// on the fly, enforcing `max_local_spool_bytes`, registering upstream, and enqueuing upload.
    pub async fn accept_stream_handoff(
        &self,
        raw_key: &str,
        declared_size: Option<u64>,
        ttl_secs: Option<u64>,
        content_type: Option<String>,
        mut body: Body,
    ) -> Result<HandoffResponse, (StatusCode, String)> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        if let Some(sz) = declared_size {
            let current_bytes = self.current_spool_bytes().await;
            if current_bytes.saturating_add(sz) > self.config.max_local_spool_bytes {
                return Err((
                    StatusCode::INSUFFICIENT_STORAGE,
                    format!(
                        "local spool budget exceeded ({current_bytes} + {sz} > {})",
                        self.config.max_local_spool_bytes
                    ),
                ));
            }
        }

        let job_id = Uuid::new_v4().to_string();
        let blob_path = self.config.spool_dir.join(format!("{job_id}.blob"));
        let mut file = File::create(&blob_path).await.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to create spool blob: {e}"),
            )
        })?;

        let mut hasher = Sha256::new();
        let mut size_bytes = 0u64;
        let mut in_flight = InFlightBytesGuard::new(self.in_flight_bytes.clone());

        while let Some(frame_res) = body.frame().await {
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    drop(file);
                    let _ = tokio::fs::remove_file(&blob_path).await;
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("streaming handoff interrupted: {e}"),
                    ));
                }
            };
            if let Some(chunk) = frame.data_ref() {
                let chunk_len = chunk.len() as u64;
                let current_bytes = self.current_spool_bytes().await;
                if current_bytes.saturating_add(chunk_len) > self.config.max_local_spool_bytes {
                    drop(file);
                    let _ = tokio::fs::remove_file(&blob_path).await;
                    return Err((
                        StatusCode::INSUFFICIENT_STORAGE,
                        format!(
                            "local spool budget exceeded ({current_bytes} + {chunk_len} > {})",
                            self.config.max_local_spool_bytes
                        ),
                    ));
                }
                if let Err(e) = file.write_all(chunk).await {
                    drop(file);
                    let _ = tokio::fs::remove_file(&blob_path).await;
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("failed to write spool blob: {e}"),
                    ));
                }
                hasher.update(chunk);
                size_bytes = size_bytes.saturating_add(chunk_len);
                in_flight.add(chunk_len);
            }
        }

        if let Err(e) = file.flush().await {
            drop(file);
            let _ = tokio::fs::remove_file(&blob_path).await;
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to flush spool blob: {e}"),
            ));
        }
        drop(file);

        let sha256 = hex::encode(hasher.finalize());
        let content_type = content_type
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "application/octet-stream".to_string());

        let resp = self
            .enqueue_staged_blob(StagedBlob {
                job_id,
                key,
                blob_path,
                size_bytes,
                sha256,
                ttl_secs,
                content_type,
            })
            .await?;
        drop(in_flight);
        Ok(resp)
    }

    async fn try_register(
        &self,
        key: &str,
        size_bytes: u64,
        sha256: &str,
        ttl_secs: Option<u64>,
        content_type: &str,
    ) -> Result<RegisterResponse, String> {
        let url = format!("{}/v1/artifacts/register", self.config.upstream_url);
        let body = RegisterRequest {
            key: key.to_string(),
            expected_size: Some(size_bytes),
            expected_sha256: Some(sha256.to_string()),
            ttl_secs,
            content_type: Some(content_type.to_string()),
        };
        let mut req = self
            .http
            .post(&url)
            .timeout(Duration::from_secs(10))
            .json(&body);
        if !self.config.upload_token.is_empty() {
            req = req.bearer_auth(&self.config.upload_token);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        if resp.status().is_success() {
            resp.json::<RegisterResponse>()
                .await
                .map_err(|e| e.to_string())
        } else {
            let st = resp.status();
            let txt = resp.text().await.unwrap_or_default();
            Err(format!("register HTTP {st}: {txt}"))
        }
    }

    fn spawn_worker(&self, job_id: String) {
        let state = self.clone();
        tokio::spawn(async move {
            let _permit = match state.sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => return,
            };

            let mut backoff = state.config.initial_retry_backoff;
            loop {
                let rec = {
                    let mut map = state.jobs.write().await;
                    let Some(r) = map.get_mut(&job_id) else {
                        return;
                    };
                    r.status = JobStatus::Uploading;
                    r.attempts += 1;
                    r.updated_at = Utc::now();
                    r.clone()
                };
                let _ = state.persist_job(&rec).await;

                match state.upload_once(&rec).await {
                    Ok(()) => {
                        info!(
                            job_id = %rec.job_id,
                            key = %rec.key,
                            bytes = rec.size_bytes,
                            attempts = rec.attempts,
                            "background artifact upload completed"
                        );
                        let _ = tokio::fs::remove_file(&rec.blob_path).await;
                        let _ = tokio::fs::remove_file(state.manifest_path(&job_id)).await;
                        {
                            let mut map = state.jobs.write().await;
                            if let Some(r) = map.get_mut(&job_id) {
                                r.status = JobStatus::Completed;
                                r.last_error = None;
                                r.updated_at = Utc::now();
                            }
                        }
                        return;
                    }
                    Err((retryable, err_msg)) => {
                        warn!(
                            job_id = %rec.job_id,
                            key = %rec.key,
                            attempt = rec.attempts,
                            retryable,
                            error = %err_msg,
                            "background artifact upload attempt failed"
                        );
                        let exhausted = !retryable || rec.attempts >= state.config.max_retries;
                        {
                            let mut map = state.jobs.write().await;
                            if let Some(r) = map.get_mut(&job_id) {
                                r.last_error = Some(err_msg.clone());
                                r.upload_id = None; // Next attempt will start fresh if server failed old session.
                                r.updated_at = Utc::now();
                                if exhausted {
                                    r.status = JobStatus::Failed;
                                } else {
                                    r.status = JobStatus::Queued;
                                }
                            }
                        }
                        if exhausted {
                            error!(job_id = %rec.job_id, key = %rec.key, "exhausted upload retries; cleaning local spool");
                            let _ = tokio::fs::remove_file(&rec.blob_path).await;
                            let _ = tokio::fs::remove_file(state.manifest_path(&job_id)).await;
                            return;
                        }
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(30));
                    }
                }
            }
        });
    }

    async fn upload_once(&self, rec: &JobRecord) -> Result<(), (bool, String)> {
        let file = File::open(&rec.blob_path)
            .await
            .map_err(|e| (false, format!("cannot open spooled blob: {e}")))?;

        let stream = ReaderStream::with_capacity(file, 64 * 1024);
        let body = if let Some(delay) = self.config.test_chunk_delay {
            use futures::StreamExt;
            let delayed = stream.then(move |item| async move {
                tokio::time::sleep(delay).await;
                item
            });
            reqwest::Body::wrap_stream(delayed)
        } else {
            reqwest::Body::wrap_stream(stream)
        };

        let url = format!("{}/v1/upload/{}", self.config.upstream_url, rec.key);
        let mut req = self
            .http
            .put(&url)
            .header("content-type", &rec.content_type)
            .header("x-artifact-sha256", &rec.sha256)
            .header("x-artifact-size", rec.size_bytes.to_string())
            .body(body);
        if !self.config.upload_token.is_empty() {
            req = req.bearer_auth(&self.config.upload_token);
        }
        if let Some(ref uid) = rec.upload_id {
            req = req.header("x-upload-id", uid);
        }
        if let Some(ttl) = rec.ttl_secs {
            req = req.header("x-artifact-ttl-secs", ttl.to_string());
        }

        let resp = req
            .send()
            .await
            .map_err(|e| (true, format!("network error: {e}")))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body_text = resp.text().await.unwrap_or_default();
        // 409 Conflict when artifact is already Ready can happen on retry after a response drop.
        if status == StatusCode::CONFLICT && body_text.contains("conflict") {
            // Check HEAD to see if it's already Ready with our SHA-256!
            if self.verify_already_ready(&rec.key, &rec.sha256).await {
                return Ok(());
            }
        }
        let retryable = status.is_server_error()
            || status == StatusCode::REQUEST_TIMEOUT
            || status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::CONFLICT;
        Err((retryable, format!("HTTP {status}: {body_text}")))
    }

    async fn verify_already_ready(&self, key: &str, expected_sha256: &str) -> bool {
        let url = format!("{}/v1/artifacts/{key}", self.config.upstream_url);
        let mut req = self.http.head(&url).timeout(Duration::from_secs(10));
        if !self.config.upload_token.is_empty() {
            req = req.bearer_auth(&self.config.upload_token);
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                let state_ok = resp
                    .headers()
                    .get("x-artifact-state")
                    .and_then(|v| v.to_str().ok())
                    == Some("ready");
                let sha_ok = resp
                    .headers()
                    .get("x-artifact-sha256")
                    .and_then(|v| v.to_str().ok())
                    == Some(expected_sha256);
                return state_ok && sha_ok;
            }
        }
        false
    }
}

async fn stage_and_hash(
    src: &Path,
    dst: &Path,
    move_source: bool,
) -> Result<(u64, String), std::io::Error> {
    if move_source && tokio::fs::rename(src, dst).await.is_ok() {
        return hash_file(dst).await;
    }
    let mut reader = File::open(src).await?;
    let mut writer = File::create(dst).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    writer.flush().await?;
    if move_source {
        let _ = tokio::fs::remove_file(src).await;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

async fn hash_file(path: &Path) -> Result<(u64, String), std::io::Error> {
    let mut reader = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

pub fn build_daemon_router(state: DaemonState) -> Router {
    Router::new()
        .route("/healthz", get(handle_daemon_healthz))
        .route("/handoff", post(handle_daemon_handoff))
        .route("/v1/handoff/{*key}", put(handle_daemon_stream_handoff))
        .route("/status/{job_id}", get(handle_daemon_status))
        .with_state(state)
}

async fn handle_daemon_healthz(State(state): State<DaemonState>) -> impl IntoResponse {
    let map = state.jobs.read().await;
    let queued = map
        .values()
        .filter(|j| j.status == JobStatus::Queued)
        .count();
    let uploading = map
        .values()
        .filter(|j| j.status == JobStatus::Uploading)
        .count();
    let completed = map
        .values()
        .filter(|j| j.status == JobStatus::Completed)
        .count();
    let failed = map
        .values()
        .filter(|j| j.status == JobStatus::Failed)
        .count();
    let local_spool_bytes: u64 = map
        .values()
        .filter(|j| matches!(j.status, JobStatus::Queued | JobStatus::Uploading))
        .map(|j| j.size_bytes)
        .sum();
    Json(serde_json::json!({
        "status": "ok",
        "queued": queued,
        "uploading": uploading,
        "completed": completed,
        "failed": failed,
        "local_spool_bytes": local_spool_bytes,
    }))
}

async fn handle_daemon_handoff(
    State(state): State<DaemonState>,
    Json(req): Json<HandoffRequest>,
) -> Response {
    match state.accept_handoff(req).await {
        Ok(resp) => (StatusCode::ACCEPTED, Json(resp)).into_response(),
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn handle_daemon_stream_handoff(
    State(state): State<DaemonState>,
    AxumPath(raw_key): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let declared_size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            headers
                .get("x-artifact-size")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
        });
    let ttl_secs = headers
        .get("x-artifact-ttl-secs")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match state
        .accept_stream_handoff(&raw_key, declared_size, ttl_secs, content_type, body)
        .await
    {
        Ok(resp) => (StatusCode::ACCEPTED, Json(resp)).into_response(),
        Err((status, msg)) => (status, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn handle_daemon_status(
    State(state): State<DaemonState>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    let map = state.jobs.read().await;
    match map.get(&job_id) {
        Some(rec) => Json(rec.clone()).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "job not found" })),
        )
            .into_response(),
    }
}
