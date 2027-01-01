use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use forge_artifacts_core::{validate_artifact_key, ByteRange, RegisterRequest, RegisterResponse};
use futures::stream::FuturesUnordered;
use futures::StreamExt;
use http_body_util::BodyExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify, RwLock};
use tokio_util::io::ReaderStream;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::chunked::{
    upload_file_with_mode, ChunkedUploadOptions, ChunkedUploadRequest, UploadMode,
    DEFAULT_DIRECT_R2_MIN_BYTES, DEFAULT_FIRST_CHUNK_SIZE, DEFAULT_MAX_IN_FLIGHT_CHUNKS,
    DEFAULT_UPLOAD_CHUNK_SIZE,
};
use crate::client::{
    download_r2_to_file_with_resume, DEFAULT_R2_GET_INITIAL_BACKOFF, DEFAULT_R2_GET_MAX_ATTEMPTS,
    DEFAULT_R2_GET_MAX_BACKOFF,
};

/// Default local completed-blob LRU cache capacity (4 GiB).
pub const DEFAULT_LOCAL_CACHE_MAX_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Default local completed-blob LRU cache TTL (15 minutes).
pub const DEFAULT_LOCAL_CACHE_TTL_SECS: u64 = 900;

/// Header used to prevent infinite peer-to-peer LAN forwarding loops.
pub const PEER_HOP_HEADER: &str = "x-forge-peer-hop";

/// Default maximum number of terminal (`Completed`/`Failed`) job records retained in memory.
pub const DEFAULT_MAX_RETAINED_TERMINAL_JOBS: usize = 256;

/// Default maximum age (24 hours) for retaining terminal (`Completed`/`Failed`) job records in memory.
pub const DEFAULT_TERMINAL_JOB_RETENTION_SECS: u64 = 24 * 3600;

/// Default per-read socket stall timeout for daemon HTTP clients (upstream, peer, R2).
pub const DEFAULT_DAEMON_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Default TCP keepalive probe interval for daemon HTTP clients.
pub const DEFAULT_DAEMON_TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Default connect + response-header timeout when probing LAN peers.
pub const DEFAULT_PEER_HEADER_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-frame body stall timeout for `PUT /v1/handoff/{*key}`.
pub const DEFAULT_STREAM_HANDOFF_FRAME_TIMEOUT: Duration = Duration::from_secs(30);

/// Persistent local LRU cache index filename inside `spool_dir/cache/`.
const CACHE_INDEX_FILENAME: &str = "cache-index.json";

/// Schema version for `cache-index.json`.
const CACHE_INDEX_VERSION: u32 = 1;

/// Upload priority tier for daemon scheduling (`high` > `normal` > `low`, FIFO within tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum UploadPriority {
    High,
    #[default]
    Normal,
    Low,
}

impl UploadPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Normal => "normal",
            Self::Low => "low",
        }
    }
}

impl fmt::Display for UploadPriority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UploadPriority {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "high" => Ok(Self::High),
            "normal" | "" => Ok(Self::Normal),
            "low" => Ok(Self::Low),
            other => Err(format!(
                "invalid upload priority '{other}' (expected high, normal, or low)"
            )),
        }
    }
}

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
    /// Size of chunk 0 for `POST /v1/upload-chunk/{key}` (default 512 KiB).
    pub upload_first_chunk_size: usize,
    /// Steady-state per-request chunk size for `POST /v1/upload-chunk/{key}` (default 8 MiB).
    pub upload_chunk_size: usize,
    /// Maximum concurrent in-flight chunks per upload after chunk 0 (default 3).
    pub max_in_flight_chunks: usize,
    /// Minimum artifact size in bytes to attempt hybrid direct-to-R2 presigned multipart upload
    /// before falling back to chunked relay (default 8 MiB; `0` disables direct-to-R2).
    pub direct_r2_min_bytes: u64,
    /// Allow legacy filesystem-path handoff (`POST /handoff`). Disabled by default when bound to
    /// non-loopback addresses (e.g. `docker0`) to prevent cross-container host file exfiltration.
    pub allow_path_handoff: bool,
    /// Maximum bytes retained in the local completed-artifact LRU cache (0 disables caching).
    pub local_cache_max_bytes: u64,
    /// TTL for entries in the local completed-artifact LRU cache.
    pub local_cache_ttl: Duration,
    /// Optional legacy single peer daemon read-only LAN URL for LAN fallback.
    /// Prefer [`Self::peer_urls`] for multi-peer LAN meshes; if both are set, `peer_url` is
    /// merged into `peer_urls` (deduplicated).
    pub peer_url: Option<String>,
    /// Optional peer daemon read-only LAN URLs (e.g. `http://192.168.1.56:7892`) for LAN fallback.
    pub peer_urls: Vec<String>,
    /// Per-read socket stall timeout for daemon upstream/peer/R2 HTTP clients (default 30s).
    pub read_timeout: Duration,
    /// Connect + response-header timeout when probing LAN peers (default 2s).
    pub peer_header_timeout: Duration,
    /// Per-frame body stall timeout for streaming `PUT /v1/handoff/{*key}` uploads (default 30s).
    pub stream_handoff_frame_timeout: Duration,
    /// Initial backoff delay for presigned R2 GET / Range-resume retries during read-through.
    pub r2_get_initial_backoff: Duration,
    /// Maximum number of terminal (`Completed`/`Failed`) job records kept in memory for `/status/{id}`.
    pub max_retained_terminal_jobs: usize,
    /// Maximum age for terminal (`Completed`/`Failed`) job records kept in memory.
    pub terminal_job_retention: Duration,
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
            upload_first_chunk_size: DEFAULT_FIRST_CHUNK_SIZE,
            upload_chunk_size: DEFAULT_UPLOAD_CHUNK_SIZE,
            max_in_flight_chunks: DEFAULT_MAX_IN_FLIGHT_CHUNKS,
            direct_r2_min_bytes: DEFAULT_DIRECT_R2_MIN_BYTES,
            allow_path_handoff: true,
            local_cache_max_bytes: DEFAULT_LOCAL_CACHE_MAX_BYTES,
            local_cache_ttl: Duration::from_secs(DEFAULT_LOCAL_CACHE_TTL_SECS),
            peer_url: None,
            peer_urls: Vec::new(),
            read_timeout: DEFAULT_DAEMON_READ_TIMEOUT,
            peer_header_timeout: DEFAULT_PEER_HEADER_TIMEOUT,
            stream_handoff_frame_timeout: DEFAULT_STREAM_HANDOFF_FRAME_TIMEOUT,
            r2_get_initial_backoff: DEFAULT_R2_GET_INITIAL_BACKOFF,
            max_retained_terminal_jobs: DEFAULT_MAX_RETAINED_TERMINAL_JOBS,
            terminal_job_retention: Duration::from_secs(DEFAULT_TERMINAL_JOB_RETENTION_SECS),
        }
    }
}

/// Request body for `POST /v1/read-through/{*key}` single-flight WAN read-through caching.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadThroughRequest {
    pub url: String,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_size: Option<u64>,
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
    #[serde(default)]
    pub priority: UploadPriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_mode: Option<UploadMode>,
    pub attempts: usize,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    #[serde(default)]
    pub priority: UploadPriority,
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
    #[serde(default)]
    pub priority: UploadPriority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Atomic telemetry counters exposed by the daemon's `GET /healthz` endpoint.
#[derive(Debug, Default)]
pub struct DaemonMetrics {
    pub completed_jobs: AtomicU64,
    pub failed_jobs: AtomicU64,
    pub local_cache_hits: AtomicU64,
    pub peer_lan_hits: AtomicU64,
    pub local_cache_misses: AtomicU64,
    pub local_cache_bytes_served: AtomicU64,
    pub peer_lan_bytes_served: AtomicU64,
    pub direct_r2_uploads: AtomicU64,
    pub relay_uploads: AtomicU64,
}

fn saturating_sub_atomic(counter: &AtomicU64, delta: u64) {
    if delta == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Relaxed);
    while let Err(next) = counter.compare_exchange_weak(
        cur,
        cur.saturating_sub(delta),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = next;
    }
}

/// Prune terminal (`Completed` / `Failed`) job records older than `max_age` or exceeding
/// `max_retained` (evicting oldest `updated_at` first). Active (`Queued` / `Uploading`) jobs
/// are NEVER pruned.
fn prune_terminal_jobs(
    jobs: &mut HashMap<String, JobRecord>,
    max_retained: usize,
    max_age: Duration,
    now: DateTime<Utc>,
) -> usize {
    let mut removed = 0usize;

    // 1. Drop terminal entries exceeding retention age.
    let expired_ids: Vec<String> = jobs
        .iter()
        .filter(|(_, rec)| matches!(rec.status, JobStatus::Completed | JobStatus::Failed))
        .filter(|(_, rec)| {
            let age = now.signed_duration_since(rec.updated_at);
            age.to_std().map(|d| d >= max_age).unwrap_or(false)
        })
        .map(|(id, _)| id.clone())
        .collect();
    for id in expired_ids {
        if jobs.remove(&id).is_some() {
            removed += 1;
        }
    }

    // 2. Enforce bounded terminal entry cap (oldest `updated_at`, then `created_at`, then `job_id`).
    let mut terminal: Vec<(DateTime<Utc>, DateTime<Utc>, String)> = jobs
        .iter()
        .filter(|(_, rec)| matches!(rec.status, JobStatus::Completed | JobStatus::Failed))
        .map(|(id, rec)| (rec.updated_at, rec.created_at, id.clone()))
        .collect();
    if terminal.len() > max_retained {
        terminal.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
        let excess = terminal.len() - max_retained;
        for (_, _, id) in terminal.into_iter().take(excess) {
            if jobs.remove(&id).is_some() {
                removed += 1;
            }
        }
    }

    removed
}

#[derive(Debug, Clone)]
pub struct CachedBlob {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub content_type: String,
    pub cached_at: Instant,
    pub last_accessed: Instant,
    pub cached_at_utc: DateTime<Utc>,
    pub last_accessed_utc: DateTime<Utc>,
    access_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCacheEntry {
    key: String,
    file_name: String,
    size_bytes: u64,
    sha256: String,
    content_type: String,
    cached_at: DateTime<Utc>,
    last_accessed: DateTime<Utc>,
    access_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedCacheIndex {
    version: u32,
    next_seq: u64,
    entries: Vec<PersistedCacheEntry>,
}

fn is_safe_cache_filename(name: &str) -> bool {
    !(name.is_empty()
        || name == "."
        || name == ".."
        || name == CACHE_INDEX_FILENAME
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0'))
}

#[derive(Default)]
struct LocalBlobCache {
    entries: HashMap<String, CachedBlob>,
    total_bytes: u64,
    next_seq: u64,
}

impl LocalBlobCache {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn to_persisted_index(&self) -> PersistedCacheIndex {
        let mut entries: Vec<PersistedCacheEntry> = self
            .entries
            .iter()
            .filter_map(|(key, blob)| {
                let file_name = blob.path.file_name()?.to_str()?.to_string();
                if !is_safe_cache_filename(&file_name) {
                    return None;
                }
                Some(PersistedCacheEntry {
                    key: key.clone(),
                    file_name,
                    size_bytes: blob.size_bytes,
                    sha256: blob.sha256.clone(),
                    content_type: blob.content_type.clone(),
                    cached_at: blob.cached_at_utc,
                    last_accessed: blob.last_accessed_utc,
                    access_seq: blob.access_seq,
                })
            })
            .collect();
        entries.sort_by_key(|e| e.access_seq);
        PersistedCacheIndex {
            version: CACHE_INDEX_VERSION,
            next_seq: self.next_seq,
            entries,
        }
    }

    fn evict_expired(&mut self, ttl: Duration) -> Vec<PathBuf> {
        let now = Instant::now();
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, v)| now.duration_since(v.cached_at) >= ttl)
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed_paths = Vec::with_capacity(expired_keys.len());
        for key in expired_keys {
            if let Some(removed) = self.entries.remove(&key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
                removed_paths.push(removed.path);
            }
        }
        removed_paths
    }

    fn evict_over_budget(&mut self, max_bytes: u64, protected_key: Option<&str>) -> Vec<PathBuf> {
        let mut removed_paths = Vec::new();
        while self.total_bytes > max_bytes {
            let victim = self
                .entries
                .iter()
                .filter(|(k, _)| protected_key != Some(k.as_str()))
                .min_by_key(|(_, v)| (v.access_seq, v.last_accessed))
                .map(|(k, _)| k.clone());
            let Some(victim_key) = victim else {
                break;
            };
            if let Some(removed) = self.entries.remove(&victim_key) {
                self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
                removed_paths.push(removed.path);
            }
        }
        removed_paths
    }

    #[allow(clippy::too_many_arguments)]
    fn insert(
        &mut self,
        key: String,
        path: PathBuf,
        size_bytes: u64,
        sha256: String,
        content_type: String,
        max_bytes: u64,
        ttl: Duration,
    ) -> Vec<PathBuf> {
        let mut to_remove = self.evict_expired(ttl);
        if let Some(prev) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(prev.size_bytes);
            if prev.path != path {
                to_remove.push(prev.path);
            }
        }

        let now = Instant::now();
        let now_utc = Utc::now();
        let seq = self.alloc_seq();
        self.entries.insert(
            key.clone(),
            CachedBlob {
                path,
                size_bytes,
                sha256,
                content_type,
                cached_at: now,
                last_accessed: now,
                cached_at_utc: now_utc,
                last_accessed_utc: now_utc,
                access_seq: seq,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(size_bytes);

        to_remove.extend(self.evict_over_budget(max_bytes, Some(&key)));
        to_remove
    }

    fn remove_key(&mut self, key: &str) -> Option<PathBuf> {
        self.entries.remove(key).map(|removed| {
            self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
            removed.path
        })
    }

    fn get_and_touch(&mut self, key: &str, ttl: Duration) -> (Option<CachedBlob>, Vec<PathBuf>) {
        let now = Instant::now();
        if let Some(entry) = self.entries.get(key) {
            if now.duration_since(entry.cached_at) >= ttl {
                let removed = self.entries.remove(key).expect("entry exists");
                self.total_bytes = self.total_bytes.saturating_sub(removed.size_bytes);
                return (None, vec![removed.path]);
            }
        } else {
            return (None, Vec::new());
        }

        let seq = self.alloc_seq();
        let entry = self.entries.get_mut(key).expect("entry exists");
        entry.last_accessed = now;
        entry.last_accessed_utc = Utc::now();
        entry.access_seq = seq;
        (Some(entry.clone()), Vec::new())
    }
}

async fn persist_cache_index(
    cache_dir: &Path,
    local_cache: &RwLock<LocalBlobCache>,
    persist_lock: &AsyncMutex<()>,
) {
    let _guard = persist_lock.lock().await;
    let snapshot = {
        let cache = local_cache.read().await;
        cache.to_persisted_index()
    };
    if let Err(e) = tokio::fs::create_dir_all(cache_dir).await {
        warn!(error = %e, dir = %cache_dir.display(), "failed to create cache dir for cache-index.json");
        return;
    }
    let final_path = cache_dir.join(CACHE_INDEX_FILENAME);
    let tmp_path = cache_dir.join(format!("cache-index.{}.tmp", Uuid::new_v4()));
    let bytes = match serde_json::to_vec_pretty(&snapshot) {
        Ok(b) => b,
        Err(e) => {
            warn!(error = %e, "failed to serialize cache-index.json");
            return;
        }
    };
    if let Err(e) = tokio::fs::write(&tmp_path, &bytes).await {
        warn!(error = %e, path = %tmp_path.display(), "failed to write temp cache-index.json");
        let _ = tokio::fs::remove_file(&tmp_path).await;
        return;
    }
    if let Err(e) = tokio::fs::rename(&tmp_path, &final_path).await {
        warn!(
            error = %e,
            from = %tmp_path.display(),
            to = %final_path.display(),
            "failed to atomically rename cache-index.json"
        );
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }
}

#[derive(Default)]
struct PriorityQueueInner {
    high: VecDeque<String>,
    normal: VecDeque<String>,
    low: VecDeque<String>,
}

impl PriorityQueueInner {
    fn push(&mut self, priority: UploadPriority, job_id: String) {
        match priority {
            UploadPriority::High => self.high.push_back(job_id),
            UploadPriority::Normal => self.normal.push_back(job_id),
            UploadPriority::Low => self.low.push_back(job_id),
        }
    }

    fn pop(&mut self) -> Option<String> {
        self.high
            .pop_front()
            .or_else(|| self.normal.pop_front())
            .or_else(|| self.low.pop_front())
    }
}

struct PriorityQueue {
    inner: StdMutex<PriorityQueueInner>,
    notify: Notify,
}

impl PriorityQueue {
    fn new() -> Self {
        Self {
            inner: StdMutex::new(PriorityQueueInner::default()),
            notify: Notify::new(),
        }
    }

    fn push(&self, priority: UploadPriority, job_id: String) {
        {
            let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            q.push(priority, job_id);
        }
        self.notify.notify_one();
    }

    fn try_pop(&self) -> Option<String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).pop()
    }
}

struct ShutdownSignal {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Drop for ShutdownSignal {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }
}

#[derive(Clone)]
struct WorkerCtx {
    config: Arc<DaemonConfig>,
    http: Client,
    jobs: Arc<RwLock<HashMap<String, JobRecord>>>,
    local_cache: Arc<RwLock<LocalBlobCache>>,
    cache_index_lock: Arc<AsyncMutex<()>>,
    metrics: Arc<DaemonMetrics>,
    active_spool_bytes: Arc<AtomicU64>,
    queue: Arc<PriorityQueue>,
    cancelled: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
}

impl WorkerCtx {
    fn manifest_path(&self, job_id: &str) -> PathBuf {
        self.config.spool_dir.join(format!("{job_id}.job.json"))
    }

    fn cache_dir(&self) -> PathBuf {
        self.config.spool_dir.join("cache")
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

    async fn pop_next_job(&self) -> Option<String> {
        loop {
            if self.cancelled.load(Ordering::Acquire) {
                return None;
            }
            let notified = self.queue.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(job_id) = self.queue.try_pop() {
                return Some(job_id);
            }

            let shut = self.shutdown_notify.notified();
            tokio::pin!(shut);
            shut.as_mut().enable();
            if self.cancelled.load(Ordering::Acquire) {
                return None;
            }

            tokio::select! {
                _ = &mut notified => {}
                _ = &mut shut => {
                    if self.cancelled.load(Ordering::Acquire) {
                        return None;
                    }
                }
            }
        }
    }

    async fn run_worker_loop(self) {
        while let Some(job_id) = self.pop_next_job().await {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            self.process_job(job_id).await;
        }
    }

    async fn process_job(&self, job_id: String) {
        let rec = {
            let mut map = self.jobs.write().await;
            let Some(r) = map.get_mut(&job_id) else {
                return;
            };
            if !matches!(r.status, JobStatus::Queued) {
                return;
            }
            r.status = JobStatus::Uploading;
            r.attempts += 1;
            r.updated_at = Utc::now();
            r.clone()
        };
        let _ = self.persist_job(&rec).await;

        match self.upload_once(&rec).await {
            Ok(upload_mode) => {
                match upload_mode {
                    UploadMode::DirectR2 => {
                        self.metrics
                            .direct_r2_uploads
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    UploadMode::RelayChunked => {
                        self.metrics.relay_uploads.fetch_add(1, Ordering::Relaxed);
                    }
                }
                info!(
                    job_id = %rec.job_id,
                    key = %rec.key,
                    priority = %rec.priority,
                    upload_mode = %upload_mode,
                    bytes = rec.size_bytes,
                    attempts = rec.attempts,
                    "background artifact upload completed"
                );
                let _ = tokio::fs::remove_file(self.manifest_path(&job_id)).await;
                self.cache_or_delete_completed_blob(&rec).await;
                saturating_sub_atomic(&self.active_spool_bytes, rec.size_bytes);
                self.metrics.completed_jobs.fetch_add(1, Ordering::Relaxed);
                {
                    let mut map = self.jobs.write().await;
                    let now = Utc::now();
                    if let Some(r) = map.get_mut(&job_id) {
                        r.status = JobStatus::Completed;
                        r.upload_mode = Some(upload_mode);
                        r.last_error = None;
                        r.updated_at = now;
                    }
                    prune_terminal_jobs(
                        &mut map,
                        self.config.max_retained_terminal_jobs,
                        self.config.terminal_job_retention,
                        now,
                    );
                }
            }
            Err((retryable, err_msg)) => {
                warn!(
                    job_id = %rec.job_id,
                    key = %rec.key,
                    priority = %rec.priority,
                    attempt = rec.attempts,
                    retryable,
                    error = %err_msg,
                    "background artifact upload attempt failed"
                );
                let exhausted = !retryable || rec.attempts >= self.config.max_retries;
                let updated_rec = {
                    let mut map = self.jobs.write().await;
                    let now = Utc::now();
                    let updated = if let Some(r) = map.get_mut(&job_id) {
                        r.last_error = Some(err_msg.clone());
                        r.upload_id = None; // Next attempt will start fresh if server failed old session.
                        r.updated_at = now;
                        if exhausted {
                            r.status = JobStatus::Failed;
                        } else {
                            r.status = JobStatus::Queued;
                        }
                        Some(r.clone())
                    } else {
                        None
                    };
                    if exhausted {
                        prune_terminal_jobs(
                            &mut map,
                            self.config.max_retained_terminal_jobs,
                            self.config.terminal_job_retention,
                            now,
                        );
                    }
                    updated
                };
                if exhausted {
                    saturating_sub_atomic(&self.active_spool_bytes, rec.size_bytes);
                    self.metrics.failed_jobs.fetch_add(1, Ordering::Relaxed);
                    error!(job_id = %rec.job_id, key = %rec.key, "exhausted upload retries; cleaning local spool");
                    let _ = tokio::fs::remove_file(&rec.blob_path).await;
                    let _ = tokio::fs::remove_file(self.manifest_path(&job_id)).await;
                    return;
                }
                if let Some(ref persisted) = updated_rec {
                    let _ = self.persist_job(persisted).await;
                }

                // Re-enqueue after exponential backoff without blocking this worker slot!
                let shift = rec.attempts.saturating_sub(1).min(16) as u32;
                let mult = 1u32.checked_shl(shift).unwrap_or(u32::MAX);
                let backoff = self
                    .config
                    .initial_retry_backoff
                    .saturating_mul(mult)
                    .min(Duration::from_secs(30));
                let queue = self.queue.clone();
                let cancelled = self.cancelled.clone();
                let shutdown_notify = self.shutdown_notify.clone();
                let priority = rec.priority;
                tokio::spawn(async move {
                    let shut = shutdown_notify.notified();
                    tokio::pin!(shut);
                    shut.as_mut().enable();
                    if cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(backoff) => {
                            if !cancelled.load(Ordering::Acquire) {
                                queue.push(priority, job_id);
                            }
                        }
                        _ = &mut shut => {}
                    }
                });
            }
        }
    }

    async fn cache_or_delete_completed_blob(&self, rec: &JobRecord) {
        if self.config.local_cache_max_bytes == 0
            || rec.size_bytes > self.config.local_cache_max_bytes
        {
            let _ = tokio::fs::remove_file(&rec.blob_path).await;
            return;
        }

        let cache_dir = self.cache_dir();
        if let Err(e) = tokio::fs::create_dir_all(&cache_dir).await {
            warn!(error = %e, "failed to create local cache dir; removing blob");
            let _ = tokio::fs::remove_file(&rec.blob_path).await;
            return;
        }

        let cached_path = cache_dir.join(format!("{}.blob", rec.job_id));
        let moved = match tokio::fs::rename(&rec.blob_path, &cached_path).await {
            Ok(()) => true,
            Err(_) => {
                if tokio::fs::copy(&rec.blob_path, &cached_path).await.is_ok() {
                    let _ = tokio::fs::remove_file(&rec.blob_path).await;
                    true
                } else {
                    false
                }
            }
        };

        if !moved {
            let _ = tokio::fs::remove_file(&rec.blob_path).await;
            return;
        }

        let evicted = {
            let mut cache = self.local_cache.write().await;
            cache.insert(
                rec.key.clone(),
                cached_path,
                rec.size_bytes,
                rec.sha256.clone(),
                rec.content_type.clone(),
                self.config.local_cache_max_bytes,
                self.config.local_cache_ttl,
            )
        };
        for path in evicted {
            let _ = tokio::fs::remove_file(path).await;
        }
        persist_cache_index(&cache_dir, &self.local_cache, &self.cache_index_lock).await;
    }

    async fn upload_once(&self, rec: &JobRecord) -> Result<UploadMode, (bool, String)> {
        let req = ChunkedUploadRequest {
            base_url: &self.config.upstream_url,
            token: (!self.config.upload_token.is_empty())
                .then_some(self.config.upload_token.as_str()),
            key: &rec.key,
            file_path: &rec.blob_path,
            size_bytes: rec.size_bytes,
            sha256: &rec.sha256,
            content_type: &rec.content_type,
            ttl_secs: rec.ttl_secs,
            existing_upload_id: rec.upload_id.as_deref(),
        };
        let opts = ChunkedUploadOptions {
            first_chunk_size: self.config.upload_first_chunk_size,
            chunk_size: self.config.upload_chunk_size,
            max_in_flight_chunks: self.config.max_in_flight_chunks,
            direct_r2_min_bytes: self.config.direct_r2_min_bytes,
            max_chunk_retries: 5,
            initial_chunk_backoff: self.config.initial_retry_backoff,
            max_complete_retries: 5,
            test_chunk_delay: self.config.test_chunk_delay,
        };

        match upload_file_with_mode(&self.http, &req, &opts).await {
            Ok(outcome) => Ok(outcome.mode),
            Err(err) => {
                if err.status() == Some(StatusCode::CONFLICT.as_u16())
                    && self.verify_already_ready(&rec.key, &rec.sha256).await
                {
                    return Ok(UploadMode::RelayChunked);
                }
                // 409: another upload holds the key. One more attempt covers a commit
                // that is just finishing; more only delays the producer's fallback.
                let conflict_repeated =
                    err.status() == Some(StatusCode::CONFLICT.as_u16()) && rec.attempts >= 2;
                Err((
                    err.is_retryable() && !conflict_repeated,
                    err.message().to_string(),
                ))
            }
        }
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

#[derive(Clone)]
struct InFlightResult {
    path: PathBuf,
    size_bytes: u64,
    sha256: String,
    content_type: String,
    /// Keeps an uncached temp blob alive while concurrent waiters open it.
    _temp_guard: Option<Arc<TempBlobGuard>>,
}

#[derive(Clone)]
enum InFlightState {
    Pending,
    Ready(InFlightResult),
    Failed(String),
}

struct InFlightDownload {
    tx: watch::Sender<InFlightState>,
}

struct InFlightCleanupGuard {
    key: String,
    map: Arc<StdMutex<HashMap<String, Arc<InFlightDownload>>>>,
    tx: watch::Sender<InFlightState>,
}

impl Drop for InFlightCleanupGuard {
    fn drop(&mut self) {
        if matches!(*self.tx.borrow(), InFlightState::Pending) {
            let _ = self
                .tx
                .send(InFlightState::Failed("read-through task aborted".into()));
        }
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&self.key);
    }
}

fn normalize_peer_urls(peer_url: Option<String>, peer_urls: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in peer_url.into_iter().chain(peer_urls) {
        for part in raw.split(',') {
            let normalized = part.trim().trim_end_matches('/').to_string();
            if !normalized.is_empty() && seen.insert(normalized.clone()) {
                out.push(normalized);
            }
        }
    }
    out
}

#[derive(Clone)]
pub struct DaemonState {
    #[cfg(any(test, feature = "piece-observer"))]
    observer: Option<crate::observer::PieceObserver>,
    pub config: Arc<DaemonConfig>,
    pub http: Client,
    r2_http: Client,
    peer_http: Client,
    pub jobs: Arc<RwLock<HashMap<String, JobRecord>>>,
    local_cache: Arc<RwLock<LocalBlobCache>>,
    cache_index_lock: Arc<AsyncMutex<()>>,
    in_flight_fetches: Arc<StdMutex<HashMap<String, Arc<InFlightDownload>>>>,
    pub metrics: Arc<DaemonMetrics>,
    queue: Arc<PriorityQueue>,
    active_spool_bytes: Arc<AtomicU64>,
    in_flight_bytes: Arc<AtomicU64>,
    _shutdown: Arc<ShutdownSignal>,
}

struct TempBlobGuard(Option<PathBuf>);

impl TempBlobGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempBlobGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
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
        saturating_sub_atomic(&self.counter, self.tracked);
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
    priority: UploadPriority,
}

impl DaemonState {
    /// Install before cloning this state or constructing routers. Use only on
    /// a supervisor-owned daemon dedicated to one repository trust domain.
    #[cfg(any(test, feature = "piece-observer"))]
    pub fn with_piece_observer(mut self, observer: crate::observer::PieceObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    pub async fn new(mut config: DaemonConfig) -> Result<Self, std::io::Error> {
        let normalized_peers = normalize_peer_urls(
            config.peer_url.take(),
            std::mem::take(&mut config.peer_urls),
        );
        config.peer_url = normalized_peers.first().cloned();
        config.peer_urls = normalized_peers;

        tokio::fs::create_dir_all(&config.spool_dir).await?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(config.read_timeout)
            .tcp_keepalive(DEFAULT_DAEMON_TCP_KEEPALIVE)
            .timeout(Duration::from_secs(1800))
            .build()
            .expect("reqwest client");
        let r2_http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(config.read_timeout)
            .tcp_keepalive(DEFAULT_DAEMON_TCP_KEEPALIVE)
            .timeout(Duration::from_secs(1800))
            .build()
            .expect("reqwest r2 client");
        let peer_http = Client::builder()
            .connect_timeout(Duration::from_millis(500).min(config.peer_header_timeout))
            .read_timeout(config.read_timeout)
            .tcp_keepalive(DEFAULT_DAEMON_TCP_KEEPALIVE)
            .timeout(Duration::from_secs(600))
            .build()
            .expect("reqwest peer client");

        let config = Arc::new(config);
        let jobs = Arc::new(RwLock::new(HashMap::new()));
        let local_cache = Arc::new(RwLock::new(LocalBlobCache::default()));
        let cache_index_lock = Arc::new(AsyncMutex::new(()));
        let in_flight_fetches = Arc::new(StdMutex::new(HashMap::new()));
        let metrics = Arc::new(DaemonMetrics::default());
        let queue = Arc::new(PriorityQueue::new());
        let active_spool_bytes = Arc::new(AtomicU64::new(0));
        let cancelled = Arc::new(AtomicBool::new(false));
        let shutdown_notify = Arc::new(Notify::new());
        let shutdown = Arc::new(ShutdownSignal {
            cancelled: cancelled.clone(),
            notify: shutdown_notify.clone(),
        });

        let state = Self {
            #[cfg(any(test, feature = "piece-observer"))]
            observer: None,
            config: config.clone(),
            http: http.clone(),
            r2_http,
            peer_http,
            jobs: jobs.clone(),
            local_cache: local_cache.clone(),
            cache_index_lock: cache_index_lock.clone(),
            in_flight_fetches,
            metrics: metrics.clone(),
            queue: queue.clone(),
            active_spool_bytes: active_spool_bytes.clone(),
            in_flight_bytes: Arc::new(AtomicU64::new(0)),
            _shutdown: shutdown,
        };

        // Reload persistent local LRU cache from `cache-index.json`, drop expired/missing files,
        // and unlink any orphan files inside `spool_dir/cache/`.
        state.recover_persisted_cache().await;

        // Recover unfinished spool jobs before spawning workers so priority order is preserved.
        state.recover_persisted_jobs().await?;

        // Spawn fixed worker pool pulling from the priority queue.
        let worker_count = config.max_concurrent_uploads.max(1);
        for _ in 0..worker_count {
            let ctx = WorkerCtx {
                config: config.clone(),
                http: http.clone(),
                jobs: jobs.clone(),
                local_cache: local_cache.clone(),
                cache_index_lock: cache_index_lock.clone(),
                metrics: metrics.clone(),
                active_spool_bytes: active_spool_bytes.clone(),
                queue: queue.clone(),
                cancelled: cancelled.clone(),
                shutdown_notify: shutdown_notify.clone(),
            };
            tokio::spawn(ctx.run_worker_loop());
        }

        // Spawn periodic background TTL expiration janitor for the local LRU cache.
        if config.local_cache_max_bytes > 0 {
            let weak_cache = Arc::downgrade(&local_cache);
            let janitor_cache_dir = config.spool_dir.join("cache");
            let janitor_index_lock = cache_index_lock.clone();
            let ttl = config.local_cache_ttl;
            let interval = ttl.clamp(Duration::from_millis(50), Duration::from_secs(30));
            let janitor_cancelled = cancelled.clone();
            let janitor_notify = shutdown_notify.clone();
            tokio::spawn(async move {
                loop {
                    let shut = janitor_notify.notified();
                    tokio::pin!(shut);
                    shut.as_mut().enable();
                    if janitor_cancelled.load(Ordering::Acquire) {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(interval) => {}
                        _ = &mut shut => {
                            return;
                        }
                    }
                    let Some(cache_arc) = weak_cache.upgrade() else {
                        return;
                    };
                    let evicted = {
                        let mut guard = cache_arc.write().await;
                        guard.evict_expired(ttl)
                    };
                    if !evicted.is_empty() {
                        for path in evicted {
                            let _ = tokio::fs::remove_file(path).await;
                        }
                        persist_cache_index(&janitor_cache_dir, &cache_arc, &janitor_index_lock)
                            .await;
                    }
                }
            });
        }

        Ok(state)
    }

    /// Load `spool_dir/cache/cache-index.json` if present, discard expired/missing/corrupt or
    /// over-budget entries, reap any orphan files in `spool_dir/cache/`, and atomically rewrite
    /// `cache-index.json` if needed.
    async fn recover_persisted_cache(&self) {
        let cache_dir = self.config.spool_dir.join("cache");
        if tokio::fs::metadata(&cache_dir).await.is_err() {
            return;
        }

        // If local caching is disabled on this run, remove all leftover cache files cleanly.
        if self.config.local_cache_max_bytes == 0 {
            if let Ok(mut rd) = tokio::fs::read_dir(&cache_dir).await {
                while let Ok(Some(ent)) = rd.next_entry().await {
                    let path = ent.path();
                    if tokio::fs::remove_file(&path).await.is_err() {
                        let _ = tokio::fs::remove_dir_all(&path).await;
                    }
                }
            }
            let _ = tokio::fs::remove_dir(&cache_dir).await;
            return;
        }

        let index_path = cache_dir.join(CACHE_INDEX_FILENAME);
        let parsed_index = match tokio::fs::read(&index_path).await {
            Ok(bytes) => match serde_json::from_slice::<PersistedCacheIndex>(&bytes) {
                Ok(idx) => Some(idx),
                Err(e) => {
                    warn!(
                        path = %index_path.display(),
                        error = %e,
                        "corrupt cache-index.json; resetting local cache and reaping orphans"
                    );
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                warn!(
                    path = %index_path.display(),
                    error = %e,
                    "failed to read cache-index.json; reaping orphans"
                );
                None
            }
        };

        let mut valid_filenames: HashSet<String> = HashSet::new();
        let mut recovered_count = 0usize;
        let mut dropped_count = 0usize;

        if let Some(idx) = parsed_index {
            let now_utc = Utc::now();
            let now_inst = Instant::now();
            let ttl = self.config.local_cache_ttl;
            let mut valid_entries: Vec<(String, CachedBlob)> = Vec::new();
            let mut max_seq = idx.next_seq;

            for entry in idx.entries {
                if !is_safe_cache_filename(&entry.file_name) {
                    dropped_count += 1;
                    continue;
                }
                let elapsed_signed = now_utc.signed_duration_since(entry.cached_at);
                let elapsed = if elapsed_signed.num_nanoseconds().unwrap_or(i64::MAX) <= 0 {
                    Duration::ZERO
                } else {
                    elapsed_signed.to_std().unwrap_or(Duration::MAX)
                };
                if elapsed >= ttl {
                    dropped_count += 1;
                    continue;
                }

                let blob_path = cache_dir.join(&entry.file_name);
                let meta = match tokio::fs::symlink_metadata(&blob_path).await {
                    Ok(m) if m.is_file() => m,
                    _ => {
                        dropped_count += 1;
                        continue;
                    }
                };
                if meta.len() != entry.size_bytes {
                    dropped_count += 1;
                    continue;
                }

                let access_elapsed_signed = now_utc.signed_duration_since(entry.last_accessed);
                let access_elapsed =
                    if access_elapsed_signed.num_nanoseconds().unwrap_or(i64::MAX) <= 0 {
                        Duration::ZERO
                    } else {
                        access_elapsed_signed.to_std().unwrap_or(elapsed)
                    };
                let cached_at_inst = now_inst.checked_sub(elapsed).unwrap_or(now_inst);
                let last_accessed_inst = now_inst.checked_sub(access_elapsed).unwrap_or(now_inst);
                max_seq = max_seq.max(entry.access_seq);

                valid_entries.push((
                    entry.key,
                    CachedBlob {
                        path: blob_path,
                        size_bytes: entry.size_bytes,
                        sha256: entry.sha256,
                        content_type: entry.content_type,
                        cached_at: cached_at_inst,
                        last_accessed: last_accessed_inst,
                        cached_at_utc: entry.cached_at,
                        last_accessed_utc: entry.last_accessed,
                        access_seq: entry.access_seq,
                    },
                ));
            }

            // Populate in-memory cache and enforce current `local_cache_max_bytes` budget.
            let mut cache = self.local_cache.write().await;
            cache.next_seq = max_seq;
            for (key, blob) in valid_entries {
                if let Some(prev) = cache.entries.get(&key) {
                    if prev.access_seq >= blob.access_seq {
                        dropped_count += 1;
                        continue;
                    }
                }
                if let Some(prev) = cache.entries.remove(&key) {
                    cache.total_bytes = cache.total_bytes.saturating_sub(prev.size_bytes);
                    dropped_count += 1;
                }
                cache.total_bytes = cache.total_bytes.saturating_add(blob.size_bytes);
                cache.entries.insert(key, blob);
            }
            let over_budget = cache.evict_over_budget(self.config.local_cache_max_bytes, None);
            dropped_count += over_budget.len();
            recovered_count = cache.entries.len();
            for blob in cache.entries.values() {
                if let Some(name) = blob.path.file_name().and_then(|n| n.to_str()) {
                    valid_filenames.insert(name.to_string());
                }
            }
        }

        if recovered_count > 0 {
            valid_filenames.insert(CACHE_INDEX_FILENAME.to_string());
        }

        // Unlink every orphan file (expired blobs, stale blobs, leftover `.tmp` files, or
        // corrupt `cache-index.json` when nothing survived) inside `spool_dir/cache/`.
        let mut reaped_orphans = 0usize;
        if let Ok(mut rd) = tokio::fs::read_dir(&cache_dir).await {
            while let Ok(Some(ent)) = rd.next_entry().await {
                let path = ent.path();
                let keep = ent
                    .file_name()
                    .to_str()
                    .map(|n| valid_filenames.contains(n))
                    .unwrap_or(false);
                if !keep {
                    reaped_orphans += 1;
                    if tokio::fs::remove_file(&path).await.is_err() {
                        let _ = tokio::fs::remove_dir_all(&path).await;
                    }
                }
            }
        }

        if recovered_count > 0 && (dropped_count > 0 || reaped_orphans > 0) {
            persist_cache_index(&cache_dir, &self.local_cache, &self.cache_index_lock).await;
        }
        if recovered_count > 0 || dropped_count > 0 || reaped_orphans > 0 {
            info!(
                recovered_count,
                dropped_count,
                reaped_orphans,
                "restored persistent local LRU cache from cache-index.json"
            );
        }
    }

    /// Reload any unfinished `.job.json` manifests from disk after a daemon restart and re-enqueue them.
    async fn recover_persisted_jobs(&self) -> Result<(), std::io::Error> {
        let mut recovered = Vec::new();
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
                                    info!(
                                        job_id = %rec.job_id,
                                        key = %rec.key,
                                        priority = %rec.priority,
                                        "recovered pending upload job from spool"
                                    );
                                    recovered.push(rec);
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

        // Preserve FIFO arrival order within each priority tier on recovery.
        recovered.sort_by_key(|r| r.created_at);
        let mut jobs = self.jobs.write().await;
        for rec in recovered {
            let job_id = rec.job_id.clone();
            let priority = rec.priority;
            let sz = rec.size_bytes;
            jobs.insert(job_id.clone(), rec);
            self.active_spool_bytes.fetch_add(sz, Ordering::Relaxed);
            self.queue.push(priority, job_id);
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

    /// Lock-free O(1) snapshot of active queued/uploading + currently streaming spool bytes.
    fn current_spool_bytes(&self) -> u64 {
        self.active_spool_bytes
            .load(Ordering::Relaxed)
            .saturating_add(self.in_flight_bytes.load(Ordering::Relaxed))
    }

    /// Snapshot of current local LRU cache usage `(entries, total_bytes)`.
    pub async fn local_cache_stats(&self) -> (usize, u64) {
        let cache = self.local_cache.read().await;
        (cache.entries.len(), cache.total_bytes)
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
            priority,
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
            priority,
            upload_mode: None,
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
        self.active_spool_bytes
            .fetch_add(size_bytes, Ordering::Relaxed);
        self.jobs.write().await.insert(job_id.clone(), rec);
        self.queue.push(priority, job_id.clone());

        Ok(HandoffResponse {
            job_id,
            key,
            size_bytes,
            sha256,
            registered,
            upload_id,
            status: JobStatus::Queued,
            priority,
            ttl_secs,
        })
    }

    /// Stage `src_path` into local spool, register with upstream immediately, persist job, and enqueue upload.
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

        let current_bytes = self.current_spool_bytes();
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
            priority: req.priority,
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
        priority: UploadPriority,
        mut body: Body,
    ) -> Result<HandoffResponse, (StatusCode, String)> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        if let Some(sz) = declared_size {
            let current_bytes = self.current_spool_bytes();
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
        // Ensure mid-stream client disconnect / cancellation cannot leak an orphaned `.blob` file.
        let mut blob_guard = TempBlobGuard::new(blob_path.clone());

        let mut hasher = Sha256::new();
        let mut size_bytes = 0u64;
        let mut in_flight = InFlightBytesGuard::new(self.in_flight_bytes.clone());

        #[cfg(any(test, feature = "piece-observer"))]
        let mut observer = self
            .observer
            .as_ref()
            .and_then(|o| o.stream(&key, declared_size));
        let frame_timeout = self.config.stream_handoff_frame_timeout;
        loop {
            let frame_res = match tokio::time::timeout(frame_timeout, body.frame()).await {
                Ok(Some(res)) => res,
                Ok(None) => break,
                Err(_) => {
                    drop(file);
                    warn!(
                        key = %key,
                        job_id = %job_id,
                        received_bytes = size_bytes,
                        timeout_ms = frame_timeout.as_millis() as u64,
                        "streaming handoff body stalled past per-frame timeout; aborting"
                    );
                    return Err((
                        StatusCode::REQUEST_TIMEOUT,
                        format!(
                            "streaming handoff stalled for {}ms after {size_bytes} bytes",
                            frame_timeout.as_millis()
                        ),
                    ));
                }
            };
            let frame = match frame_res {
                Ok(f) => f,
                Err(e) => {
                    drop(file);
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("streaming handoff interrupted: {e}"),
                    ));
                }
            };
            if let Some(chunk) = frame.data_ref() {
                let chunk_len = chunk.len() as u64;
                let current_bytes = self.current_spool_bytes();
                if current_bytes.saturating_add(chunk_len) > self.config.max_local_spool_bytes {
                    drop(file);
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
                    return Err((
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("failed to write spool blob: {e}"),
                    ));
                }
                hasher.update(chunk);
                #[cfg(any(test, feature = "piece-observer"))]
                if let Some(transfer) = &mut observer {
                    transfer.push(size_bytes, chunk);
                }
                size_bytes = size_bytes.saturating_add(chunk_len);
                in_flight.add(chunk_len);
            }
        }

        if let Err(e) = file.flush().await {
            drop(file);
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

        blob_guard.disarm();
        let resp = self
            .enqueue_staged_blob(StagedBlob {
                job_id,
                key,
                blob_path,
                size_bytes,
                sha256,
                ttl_secs,
                content_type,
                priority,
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

    async fn open_local_blob(&self, key: &str) -> Option<(File, u64, String, String)> {
        // 1. Check active (Queued or Uploading) jobs first — their `.blob` files are already
        //    fully written to local disk and immediately streamable over localhost/LAN!
        let active_candidate = {
            let map = self.jobs.read().await;
            map.values()
                .filter(|j| {
                    j.key == key && matches!(j.status, JobStatus::Queued | JobStatus::Uploading)
                })
                .max_by_key(|j| j.updated_at)
                .map(|j| {
                    (
                        j.blob_path.clone(),
                        j.size_bytes,
                        j.sha256.clone(),
                        j.content_type.clone(),
                    )
                })
        };
        if let Some((path, size_bytes, sha256, content_type)) = active_candidate {
            if let Ok(file) = File::open(&path).await {
                return Some((file, size_bytes, sha256, content_type));
            }
        }

        // 2. Check completed local LRU cache.
        let (cached, expired_paths) = {
            let mut cache = self.local_cache.write().await;
            cache.get_and_touch(key, self.config.local_cache_ttl)
        };
        let mut cache_mutated = !expired_paths.is_empty();
        for p in expired_paths {
            let _ = tokio::fs::remove_file(p).await;
        }
        if let Some(entry) = cached {
            if let Ok(file) = File::open(&entry.path).await {
                if cache_mutated {
                    let cache_dir = self.config.spool_dir.join("cache");
                    persist_cache_index(&cache_dir, &self.local_cache, &self.cache_index_lock)
                        .await;
                }
                return Some((file, entry.size_bytes, entry.sha256, entry.content_type));
            }
            // Cached file vanished on disk; evict stale metadata immediately.
            let removed = {
                let mut cache = self.local_cache.write().await;
                cache.remove_key(key)
            };
            if removed.is_some() {
                cache_mutated = true;
            }
        }

        if cache_mutated {
            let cache_dir = self.config.spool_dir.join("cache");
            persist_cache_index(&cache_dir, &self.local_cache, &self.cache_index_lock).await;
        }

        None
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

/// Primary daemon HTTP router (handoff + status + local LRU cache + read-through + healthz).
pub fn build_daemon_router(state: DaemonState) -> Router {
    Router::new()
        .route("/healthz", get(handle_daemon_healthz))
        .route("/handoff", post(handle_daemon_handoff))
        .route("/v1/handoff/{*key}", put(handle_daemon_stream_handoff))
        .route("/v1/local/{*key}", get(handle_daemon_local_get))
        .route("/v1/read-through/{*key}", post(handle_daemon_read_through))
        .route("/status/{job_id}", get(handle_daemon_status))
        .with_state(state)
}

/// Read-only LAN peer router (`--peer-bind`). Exposes ONLY `GET /v1/local/{*key}` and `GET /healthz`.
/// NEVER exposes `PUT /v1/handoff` or `POST /handoff`!
pub fn build_peer_router(state: DaemonState) -> Router {
    Router::new()
        .route("/healthz", get(handle_daemon_healthz))
        .route("/v1/local/{*key}", get(handle_daemon_local_get))
        .with_state(state)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonHealthzResponse {
    pub status: String,
    pub queued: usize,
    pub uploading: usize,
    pub completed: u64,
    pub failed: u64,
    pub local_spool_bytes: u64,
    pub local_cache_entries: usize,
    pub local_cache_bytes: u64,
    pub local_cache_hits: u64,
    pub peer_lan_hits: u64,
    pub local_cache_misses: u64,
    pub local_cache_bytes_served: u64,
    pub peer_lan_bytes_served: u64,
    pub direct_r2_uploads: u64,
    pub relay_uploads: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DaemonErrorResponse {
    pub error: String,
}

fn daemon_error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(DaemonErrorResponse { error: msg.into() })).into_response()
}

async fn handle_daemon_healthz(State(state): State<DaemonState>) -> impl IntoResponse {
    let (queued, uploading) = {
        let map = state.jobs.read().await;
        let queued = map
            .values()
            .filter(|j| j.status == JobStatus::Queued)
            .count();
        let uploading = map
            .values()
            .filter(|j| j.status == JobStatus::Uploading)
            .count();
        (queued, uploading)
    };
    let local_spool_bytes = state.active_spool_bytes.load(Ordering::Relaxed);
    let (local_cache_entries, local_cache_bytes) = state.local_cache_stats().await;
    let m = &state.metrics;
    Json(DaemonHealthzResponse {
        status: "ok".to_string(),
        queued,
        uploading,
        completed: m.completed_jobs.load(Ordering::Relaxed),
        failed: m.failed_jobs.load(Ordering::Relaxed),
        local_spool_bytes,
        local_cache_entries,
        local_cache_bytes,
        local_cache_hits: m.local_cache_hits.load(Ordering::Relaxed),
        peer_lan_hits: m.peer_lan_hits.load(Ordering::Relaxed),
        local_cache_misses: m.local_cache_misses.load(Ordering::Relaxed),
        local_cache_bytes_served: m.local_cache_bytes_served.load(Ordering::Relaxed),
        peer_lan_bytes_served: m.peer_lan_bytes_served.load(Ordering::Relaxed),
        direct_r2_uploads: m.direct_r2_uploads.load(Ordering::Relaxed),
        relay_uploads: m.relay_uploads.load(Ordering::Relaxed),
    })
}

async fn handle_daemon_handoff(
    State(state): State<DaemonState>,
    Json(req): Json<HandoffRequest>,
) -> Response {
    match state.accept_handoff(req).await {
        Ok(resp) => (StatusCode::ACCEPTED, Json(resp)).into_response(),
        Err((status, msg)) => daemon_error_response(status, msg),
    }
}

fn parse_priority_header(headers: &HeaderMap) -> Result<UploadPriority, (StatusCode, String)> {
    let Some(raw) = headers.get("x-artifact-priority") else {
        return Ok(UploadPriority::Normal);
    };
    let s = raw.to_str().map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            "invalid UTF-8 in X-Artifact-Priority header".to_string(),
        )
    })?;
    UploadPriority::from_str(s).map_err(|e| (StatusCode::BAD_REQUEST, e))
}

fn parse_optional_u64_header(
    headers: &HeaderMap,
    name: &str,
) -> Result<Option<u64>, (StatusCode, String)> {
    let Some(raw) = headers.get(name) else {
        return Ok(None);
    };
    let s = raw.to_str().map(str::trim).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid UTF-8 in {name} header"),
        )
    })?;
    if s.is_empty() {
        return Ok(None);
    }
    s.parse::<u64>().map(Some).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            format!("invalid integer in {name} header: '{s}'"),
        )
    })
}

async fn handle_daemon_stream_handoff(
    State(state): State<DaemonState>,
    AxumPath(raw_key): AxumPath<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let priority = match parse_priority_header(&headers) {
        Ok(p) => p,
        Err((status, msg)) => {
            return daemon_error_response(status, msg);
        }
    };
    let declared_size = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| {
            headers
                .get("x-artifact-size")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .and_then(|s| s.parse::<u64>().ok())
        });
    let ttl_secs = match parse_optional_u64_header(&headers, "x-artifact-ttl-secs") {
        Ok(v) => v,
        Err((status, msg)) => {
            return daemon_error_response(status, msg);
        }
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    match state
        .accept_stream_handoff(
            &raw_key,
            declared_size,
            ttl_secs,
            content_type,
            priority,
            body,
        )
        .await
    {
        Ok(resp) => (StatusCode::ACCEPTED, Json(resp)).into_response(),
        Err((status, msg)) => daemon_error_response(status, msg),
    }
}

async fn serve_local_file_response(
    mut file: File,
    size_bytes: u64,
    sha256: String,
    content_type: String,
    range_header: Option<&str>,
    metrics: Arc<DaemonMetrics>,
) -> Response {
    let mut resp_headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&content_type) {
        resp_headers.insert(header::CONTENT_TYPE, v);
    }
    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(v) = HeaderValue::from_str(&sha256) {
        resp_headers.insert("x-artifact-sha256", v);
    }
    resp_headers.insert("x-artifact-mode", HeaderValue::from_static("local-cache"));

    if let Some(range_str) = range_header {
        let parsed = match ByteRange::parse(range_str) {
            Ok(r) => r,
            Err(e) => {
                return daemon_error_response(StatusCode::BAD_REQUEST, e.to_string());
            }
        };
        if size_bytes == 0 || parsed.start >= size_bytes {
            resp_headers.insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes */{size_bytes}"))
                    .unwrap_or_else(|_| HeaderValue::from_static("bytes */0")),
            );
            return (
                StatusCode::RANGE_NOT_SATISFIABLE,
                resp_headers,
                Body::empty(),
            )
                .into_response();
        }
        let end = parsed
            .end_inclusive
            .unwrap_or(size_bytes - 1)
            .min(size_bytes - 1);
        let len = end - parsed.start + 1;
        if let Err(e) = file.seek(SeekFrom::Start(parsed.start)).await {
            return daemon_error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("seek failed: {e}"),
            );
        }
        resp_headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&len.to_string()).unwrap(),
        );
        resp_headers.insert(
            header::CONTENT_RANGE,
            HeaderValue::from_str(&format!("bytes {}-{}/{size_bytes}", parsed.start, end)).unwrap(),
        );
        metrics.local_cache_hits.fetch_add(1, Ordering::Relaxed);
        let stream = ReaderStream::with_capacity(file.take(len), 64 * 1024).inspect(move |res| {
            if let Ok(chunk) = res {
                metrics
                    .local_cache_bytes_served
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
        });
        return (
            StatusCode::PARTIAL_CONTENT,
            resp_headers,
            Body::from_stream(stream),
        )
            .into_response();
    }

    resp_headers.insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&size_bytes.to_string()).unwrap(),
    );
    metrics.local_cache_hits.fetch_add(1, Ordering::Relaxed);
    let stream = ReaderStream::with_capacity(file, 64 * 1024).inspect(move |res| {
        if let Ok(chunk) = res {
            metrics
                .local_cache_bytes_served
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        }
    });
    (StatusCode::OK, resp_headers, Body::from_stream(stream)).into_response()
}

enum PeerProbeOutcome {
    Hit(reqwest::Response),
    RangeNotSatisfiable(Option<HeaderValue>),
    Miss,
}

async fn probe_peers_concurrently(
    state: &DaemonState,
    key: &str,
    range_hdr: Option<&str>,
) -> PeerProbeOutcome {
    if state.config.peer_urls.is_empty() {
        return PeerProbeOutcome::Miss;
    }
    let header_timeout = state.config.peer_header_timeout;
    let mut probes = FuturesUnordered::new();
    for peer_url in &state.config.peer_urls {
        let endpoint = format!("{peer_url}/v1/local/{key}");
        let mut req = state.peer_http.get(&endpoint).header(PEER_HOP_HEADER, "1");
        if let Some(r) = range_hdr {
            req = req.header(header::RANGE, r);
        }
        let peer_label = peer_url.clone();
        probes.push(async move {
            let res = tokio::time::timeout(header_timeout, req.send()).await;
            (peer_label, res)
        });
    }

    let mut range_416: Option<Option<HeaderValue>> = None;
    while let Some((peer_label, outcome)) = probes.next().await {
        match outcome {
            Ok(Ok(resp))
                if resp.status() == StatusCode::OK
                    || resp.status() == StatusCode::PARTIAL_CONTENT =>
            {
                return PeerProbeOutcome::Hit(resp);
            }
            Ok(Ok(resp)) if resp.status() == StatusCode::RANGE_NOT_SATISFIABLE => {
                if range_416.is_none() {
                    range_416 = Some(resp.headers().get(header::CONTENT_RANGE).cloned());
                }
            }
            Ok(Ok(resp)) => {
                debug!(
                    key = %key,
                    peer = %peer_label,
                    status = resp.status().as_u16(),
                    "peer LAN lookup missed"
                );
            }
            Ok(Err(e)) => {
                debug!(key = %key, peer = %peer_label, error = %e, "peer LAN lookup failed");
            }
            Err(_) => {
                debug!(
                    key = %key,
                    peer = %peer_label,
                    timeout_ms = header_timeout.as_millis() as u64,
                    "peer LAN lookup timed out"
                );
            }
        }
    }

    if let Some(content_range) = range_416 {
        return PeerProbeOutcome::RangeNotSatisfiable(content_range);
    }
    PeerProbeOutcome::Miss
}

async fn handle_daemon_local_get(
    State(state): State<DaemonState>,
    AxumPath(raw_key): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let key = match validate_artifact_key(&raw_key) {
        Ok(k) => k,
        Err(e) => {
            return daemon_error_response(StatusCode::BAD_REQUEST, e.to_string());
        }
    };

    let range_hdr = headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if let Some((file, size_bytes, sha256, content_type)) = state.open_local_blob(&key).await {
        return serve_local_file_response(
            file,
            size_bytes,
            sha256,
            content_type,
            range_hdr.as_deref(),
            state.metrics.clone(),
        )
        .await;
    }

    // Peer Dell LAN fallback (skip if `X-Forge-Peer-Hop: 1` is already present to prevent loops!).
    let is_peer_hop = headers
        .get(PEER_HOP_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("1");
    if !is_peer_hop && !state.config.peer_urls.is_empty() {
        match probe_peers_concurrently(&state, &key, range_hdr.as_deref()).await {
            PeerProbeOutcome::Hit(resp) => {
                let status = resp.status();
                let mut out_headers = HeaderMap::new();
                for name in [
                    header::CONTENT_TYPE,
                    header::CONTENT_LENGTH,
                    header::CONTENT_RANGE,
                    header::ACCEPT_RANGES,
                ] {
                    if let Some(val) = resp.headers().get(&name) {
                        out_headers.insert(name, val.clone());
                    }
                }
                if let Some(val) = resp.headers().get("x-artifact-sha256") {
                    out_headers.insert("x-artifact-sha256", val.clone());
                }
                out_headers.insert("x-artifact-mode", HeaderValue::from_static("peer-lan"));
                state.metrics.peer_lan_hits.fetch_add(1, Ordering::Relaxed);
                let peer_metrics = state.metrics.clone();
                let stream = resp.bytes_stream().inspect(move |res| {
                    if let Ok(chunk) = res {
                        peer_metrics
                            .peer_lan_bytes_served
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                });
                return (status, out_headers, Body::from_stream(stream)).into_response();
            }
            PeerProbeOutcome::RangeNotSatisfiable(content_range) => {
                let mut out_headers = HeaderMap::new();
                if let Some(val) = content_range {
                    out_headers.insert(header::CONTENT_RANGE, val);
                }
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    out_headers,
                    Body::empty(),
                )
                    .into_response();
            }
            PeerProbeOutcome::Miss => {}
        }
    }

    state
        .metrics
        .local_cache_misses
        .fetch_add(1, Ordering::Relaxed);
    daemon_error_response(StatusCode::NOT_FOUND, "artifact not in local cache")
}

async fn run_read_through_leader(
    state: DaemonState,
    key: String,
    req: ReadThroughRequest,
    tx: watch::Sender<InFlightState>,
) {
    let _cleanup = InFlightCleanupGuard {
        key: key.clone(),
        map: state.in_flight_fetches.clone(),
        tx: tx.clone(),
    };

    // Re-check local cache under single-flight leadership to close any finish-vs-insert race.
    if let Some((_file, size_bytes, sha256, content_type)) = state.open_local_blob(&key).await {
        let sha_matches = req
            .expected_sha256
            .as_deref()
            .map(|exp| exp.eq_ignore_ascii_case(&sha256))
            .unwrap_or(true);
        if sha_matches {
            let cached_path = {
                let cache = state.local_cache.read().await;
                cache.entries.get(&key).map(|e| e.path.clone())
            };
            if let Some(path) = cached_path {
                let _ = tx.send(InFlightState::Ready(InFlightResult {
                    path,
                    size_bytes,
                    sha256,
                    content_type,
                    _temp_guard: None,
                }));
                return;
            }
        }
    }

    let cache_dir = state.config.spool_dir.join("cache");
    if let Err(e) = tokio::fs::create_dir_all(&cache_dir).await {
        let _ = tx.send(InFlightState::Failed(format!(
            "failed to create cache dir: {e}"
        )));
        return;
    }

    let part_path = cache_dir.join(format!(".rt-{}.part", Uuid::new_v4()));
    let mut part_guard = TempBlobGuard::new(part_path.clone());
    let dl = match download_r2_to_file_with_resume(
        &state.r2_http,
        &req.url,
        &part_path,
        DEFAULT_R2_GET_MAX_ATTEMPTS,
        state.config.r2_get_initial_backoff,
        DEFAULT_R2_GET_MAX_BACKOFF,
        #[cfg(any(test, feature = "piece-observer"))]
        state
            .observer
            .as_ref()
            .and_then(|o| o.download(&key, req.expected_size, req.expected_sha256.as_deref())),
    )
    .await
    {
        Ok(dl) => dl,
        Err(e) => {
            warn!(key = %key, error = %e, "daemon single-flight read-through WAN fetch failed");
            let _ = tx.send(InFlightState::Failed(e.to_string()));
            return;
        }
    };

    if let Some(ref exp) = req.expected_sha256 {
        if !exp.eq_ignore_ascii_case(&dl.sha256) {
            let msg = format!(
                "read-through SHA-256 mismatch: expected {exp}, got {}",
                dl.sha256
            );
            warn!(key = %key, error = %msg);
            let _ = tx.send(InFlightState::Failed(msg));
            return;
        }
    }

    let content_type = dl
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());

    if state.config.local_cache_max_bytes > 0 && dl.size_bytes <= state.config.local_cache_max_bytes
    {
        let cached_path = cache_dir.join(format!("{}.blob", Uuid::new_v4()));
        if let Err(e) = tokio::fs::rename(&part_path, &cached_path).await {
            let _ = tx.send(InFlightState::Failed(format!(
                "failed to commit read-through cache blob: {e}"
            )));
            return;
        }
        part_guard.disarm();
        let evicted = {
            let mut cache = state.local_cache.write().await;
            cache.insert(
                key.clone(),
                cached_path.clone(),
                dl.size_bytes,
                dl.sha256.clone(),
                content_type.clone(),
                state.config.local_cache_max_bytes,
                state.config.local_cache_ttl,
            )
        };
        for path in evicted {
            let _ = tokio::fs::remove_file(path).await;
        }
        persist_cache_index(&cache_dir, &state.local_cache, &state.cache_index_lock).await;
        info!(
            key = %key,
            bytes = dl.size_bytes,
            "daemon single-flight read-through cached WAN artifact locally"
        );
        let _ = tx.send(InFlightState::Ready(InFlightResult {
            path: cached_path,
            size_bytes: dl.size_bytes,
            sha256: dl.sha256,
            content_type,
            _temp_guard: None,
        }));
    } else {
        let _ = tx.send(InFlightState::Ready(InFlightResult {
            path: part_path,
            size_bytes: dl.size_bytes,
            sha256: dl.sha256,
            content_type,
            _temp_guard: Some(Arc::new(part_guard)),
        }));
    }
}

async fn handle_daemon_read_through(
    State(state): State<DaemonState>,
    AxumPath(raw_key): AxumPath<String>,
    Json(req): Json<ReadThroughRequest>,
) -> Response {
    let key = match validate_artifact_key(&raw_key) {
        Ok(k) => k,
        Err(e) => return daemon_error_response(StatusCode::BAD_REQUEST, e.to_string()),
    };
    if !req.url.starts_with("http://") && !req.url.starts_with("https://") {
        return daemon_error_response(
            StatusCode::BAD_REQUEST,
            "read-through url must use http:// or https://",
        );
    }

    // 1. Fast path: already present in local spool or LRU cache with matching digest.
    if let Some((file, size_bytes, sha256, content_type)) = state.open_local_blob(&key).await {
        let sha_matches = req
            .expected_sha256
            .as_deref()
            .map(|exp| exp.eq_ignore_ascii_case(&sha256))
            .unwrap_or(true);
        if sha_matches {
            return serve_local_file_response(
                file,
                size_bytes,
                sha256,
                content_type,
                None,
                state.metrics.clone(),
            )
            .await;
        }
    }

    // 2. Single-flight coalescing: join an existing WAN download or become the leader.
    let (mut rx, leader_tx) = {
        let mut map = state
            .in_flight_fetches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key) {
            (existing.tx.subscribe(), None)
        } else {
            let (tx, rx) = watch::channel(InFlightState::Pending);
            map.insert(key.clone(), Arc::new(InFlightDownload { tx: tx.clone() }));
            (rx, Some(tx))
        }
    };

    if let Some(tx) = leader_tx {
        let leader_state = state.clone();
        let leader_key = key.clone();
        let leader_req = req.clone();
        tokio::spawn(async move {
            run_read_through_leader(leader_state, leader_key, leader_req, tx).await;
        });
    }

    if rx
        .wait_for(|s| !matches!(s, InFlightState::Pending))
        .await
        .is_err()
    {
        return daemon_error_response(StatusCode::BAD_GATEWAY, "read-through task terminated");
    }

    let result = rx.borrow().clone();
    match result {
        InFlightState::Ready(res) => {
            if let Some(ref exp) = req.expected_sha256 {
                if !exp.eq_ignore_ascii_case(&res.sha256) {
                    return daemon_error_response(
                        StatusCode::BAD_GATEWAY,
                        format!(
                            "read-through SHA-256 mismatch: expected {exp}, got {}",
                            res.sha256
                        ),
                    );
                }
            }
            let file = match File::open(&res.path).await {
                Ok(f) => f,
                Err(e) => {
                    return daemon_error_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        format!("cached read-through blob unavailable: {e}"),
                    );
                }
            };
            // Once `File::open` succeeds, the OS fd keeps the bytes alive even if unlinked.
            let _keep_temp_open = res._temp_guard;
            let mut resp_headers = HeaderMap::new();
            if let Ok(v) = HeaderValue::from_str(&res.content_type) {
                resp_headers.insert(header::CONTENT_TYPE, v);
            }
            if let Ok(v) = HeaderValue::from_str(&res.size_bytes.to_string()) {
                resp_headers.insert(header::CONTENT_LENGTH, v);
            }
            if let Ok(v) = HeaderValue::from_str(&res.sha256) {
                resp_headers.insert("x-artifact-sha256", v);
            }
            resp_headers.insert("x-artifact-mode", HeaderValue::from_static("read-through"));
            let metrics = state.metrics.clone();
            let stream = ReaderStream::with_capacity(file, 64 * 1024).inspect(move |chunk_res| {
                if let Ok(chunk) = chunk_res {
                    metrics
                        .local_cache_bytes_served
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
            });
            (StatusCode::OK, resp_headers, Body::from_stream(stream)).into_response()
        }
        InFlightState::Failed(msg) => daemon_error_response(StatusCode::BAD_GATEWAY, msg),
        InFlightState::Pending => daemon_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "unexpected pending state",
        ),
    }
}

async fn handle_daemon_status(
    State(state): State<DaemonState>,
    AxumPath(job_id): AxumPath<String>,
) -> Response {
    let map = state.jobs.read().await;
    match map.get(&job_id) {
        Some(rec) => Json(rec.clone()).into_response(),
        None => daemon_error_response(StatusCode::NOT_FOUND, "job not found"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_job(id: &str, status: JobStatus, updated_at: DateTime<Utc>) -> JobRecord {
        JobRecord {
            job_id: id.to_string(),
            key: format!("soldr/1/1/{id}.bin"),
            blob_path: PathBuf::from(format!("/tmp/{id}.blob")),
            size_bytes: 1024,
            sha256: "0".repeat(64),
            content_type: "application/octet-stream".to_string(),
            ttl_secs: None,
            upload_id: None,
            status,
            priority: UploadPriority::Normal,
            upload_mode: None,
            attempts: 1,
            last_error: None,
            created_at: updated_at,
            updated_at,
        }
    }

    #[test]
    fn prune_terminal_jobs_enforces_age_and_cap_without_evicting_active() {
        let now = Utc::now();
        let mut map = HashMap::new();
        // Active jobs must NEVER be pruned regardless of age or cap.
        map.insert(
            "active-queued".into(),
            make_job(
                "active-queued",
                JobStatus::Queued,
                now - chrono::Duration::hours(48),
            ),
        );
        map.insert(
            "active-uploading".into(),
            make_job(
                "active-uploading",
                JobStatus::Uploading,
                now - chrono::Duration::hours(48),
            ),
        );
        // Old expired terminal job (> 24h).
        map.insert(
            "old-completed".into(),
            make_job(
                "old-completed",
                JobStatus::Completed,
                now - chrono::Duration::hours(25),
            ),
        );
        // 5 recent terminal jobs; with cap=3, oldest 2 must be evicted.
        for i in 0..5i64 {
            let status = if i % 2 == 0 {
                JobStatus::Completed
            } else {
                JobStatus::Failed
            };
            let id = format!("recent-{i}");
            map.insert(
                id.clone(),
                make_job(&id, status, now - chrono::Duration::seconds(50 - i * 10)),
            );
        }

        let removed = prune_terminal_jobs(&mut map, 3, Duration::from_secs(24 * 3600), now);
        assert_eq!(removed, 3); // old-completed + recent-0 + recent-1
        assert!(map.contains_key("active-queued"));
        assert!(map.contains_key("active-uploading"));
        assert!(!map.contains_key("old-completed"));
        assert!(!map.contains_key("recent-0"));
        assert!(!map.contains_key("recent-1"));
        assert!(map.contains_key("recent-2"));
        assert!(map.contains_key("recent-3"));
        assert!(map.contains_key("recent-4"));
        assert_eq!(map.len(), 5);
    }
}

#[cfg(test)]
#[path = "observer_tests.rs"]
mod observer_tests;
