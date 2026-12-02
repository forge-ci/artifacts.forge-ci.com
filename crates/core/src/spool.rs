use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures::Stream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{watch, RwLock};
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::protocol::{
    clamp_ttl, validate_artifact_key, validate_sha256_hex, ArtifactPhase, ByteRange,
    DEFAULT_TTL_SECS, MAX_TTL_SECS,
};
use crate::r2::{ObjectStore, StoreError};
use crate::telemetry::ServiceStats;

/// Size of disk read chunks streamed to HTTP downloaders (64 KiB).
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum SpoolError {
    #[error("invalid artifact key or metadata: {0}")]
    BadRequest(String),
    #[error("artifact not found: {0}")]
    NotFound(String),
    #[error("artifact already uploading or registered: {0}")]
    Conflict(String),
    #[error("artifact upload failed: {0}")]
    UploadFailed(String),
    #[error("artifact exceeds maximum allowed size ({max_bytes} bytes)")]
    PayloadTooLarge { max_bytes: u64 },
    #[error("digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("size mismatch: expected {expected} bytes, got {actual} bytes")]
    SizeMismatch { expected: u64, actual: u64 },
    #[error("upload stalled for longer than timeout")]
    UploadStalled,
    #[error("range not satisfiable: {0}")]
    RangeNotSatisfiable(String),
    #[error("invalid or expired lease: {0}")]
    InvalidLease(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("object store error: {0}")]
    Store(#[from] StoreError),
}

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub spool_dir: PathBuf,
    pub max_artifact_bytes: u64,
    pub max_spool_bytes: u64,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub pending_timeout: Duration,
    pub upload_stall_timeout: Duration,
    pub reader_stall_timeout: Duration,
    pub lease_reservation_ttl: Duration,
    pub presign_ttl_secs: u64,
    pub r2_commit_retries: usize,
    pub r2_commit_retry_backoff: Duration,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            spool_dir: PathBuf::from("/tmp/forge-artifacts-spool"),
            max_artifact_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_spool_bytes: 8 * 1024 * 1024 * 1024,    // 8 GiB
            default_ttl_secs: DEFAULT_TTL_SECS,
            max_ttl_secs: MAX_TTL_SECS,
            pending_timeout: Duration::from_secs(120),
            upload_stall_timeout: Duration::from_secs(90),
            reader_stall_timeout: Duration::from_secs(180),
            lease_reservation_ttl: Duration::from_secs(60),
            presign_ttl_secs: 900,
            r2_commit_retries: 3,
            r2_commit_retry_backoff: Duration::from_millis(500),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadProgress {
    pub phase: ArtifactPhase,
    pub written_bytes: u64,
    pub expected_size: Option<u64>,
    pub final_size: Option<u64>,
    pub sha256: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug)]
pub struct EntryState {
    pub phase: ArtifactPhase,
    pub upload_id: String,
    pub content_type: String,
    pub expected_size: Option<u64>,
    pub expected_sha256: Option<String>,
    pub written_bytes: u64,
    pub final_size: Option<u64>,
    pub sha256: Option<String>,
    pub error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_activity: Instant,
    pub r2_committed: bool,
    pub spool_present: bool,
    /// Lease reservations acquired via `POST /lease` before `GET /stream` attaches.
    pub reservations: HashMap<String, Instant>,
}

pub struct ArtifactEntry {
    pub key: String,
    pub spool_id: String,
    pub spool_path: PathBuf,
    pub state: Mutex<EntryState>,
    pub progress_tx: watch::Sender<UploadProgress>,
    pub active_stream_leases: AtomicUsize,
    pub spool_unlinked: AtomicBool,
    pub metrics: Arc<ArtifactMetrics>,
    pub stats: Arc<ServiceStats>,
}

impl ArtifactEntry {
    pub fn snapshot_progress(&self) -> UploadProgress {
        self.progress_tx.borrow().clone()
    }

    pub fn active_leases(&self) -> usize {
        self.active_stream_leases.load(Ordering::Acquire)
    }

    /// Try to unlink the local spool file if and only if:
    /// 1. The entry is in a terminal state (`Ready` or `Failed`), AND
    /// 2. There are zero active stream leases and zero unexpired reservations.
    ///
    /// Returns `true` if this call claimed the unlink.
    pub fn maybe_unlink_spool(&self) -> bool {
        let should_unlink = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            st.reservations.retain(|_, deadline| *deadline > now);
            let terminal = matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed);
            let no_streams = self.active_stream_leases.load(Ordering::Acquire) == 0;
            let no_reservations = st.reservations.is_empty();
            if terminal && no_streams && no_reservations && st.spool_present {
                st.spool_present = false;
                true
            } else {
                false
            }
        };

        if should_unlink && !self.spool_unlinked.swap(true, Ordering::AcqRel) {
            let path = self.spool_path.clone();
            let metrics = self.metrics.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Ok(meta) = tokio::fs::metadata(&path).await {
                        let _ = tokio::fs::remove_file(&path).await;
                        metrics.sub_spool_bytes(meta.len());
                    } else {
                        let _ = tokio::fs::remove_file(&path).await;
                    }
                    metrics.spools_unlinked.fetch_add(1, Ordering::Relaxed);
                });
            } else {
                if let Ok(meta) = std::fs::metadata(&path) {
                    let _ = std::fs::remove_file(&path);
                    metrics.sub_spool_bytes(meta.len());
                } else {
                    let _ = std::fs::remove_file(&path);
                }
                metrics.spools_unlinked.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
        false
    }

    /// Mark the entry as `Failed` (if not already `Ready` or `Failed`), waking all stalled readers.
    pub fn mark_failed(&self, reason: impl Into<String>) {
        let reason = reason.into();
        let changed = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed) {
                false
            } else {
                st.phase = ArtifactPhase::Failed;
                st.error = Some(reason.clone());
                st.last_activity = Instant::now();
                let prog = UploadProgress {
                    phase: ArtifactPhase::Failed,
                    written_bytes: st.written_bytes,
                    expected_size: st.expected_size,
                    final_size: None,
                    sha256: None,
                    error: Some(reason.clone()),
                };
                let _ = self.progress_tx.send_replace(prog);
                true
            }
        };
        if changed {
            self.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.stats.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.maybe_unlink_spool();
        }
    }
}

/// RAII guard pinning a spool file while an HTTP stream reader is active.
/// Automatically decrements `active_stream_leases` and triggers spool cleanup on drop,
/// even on client TCP disconnect, timeout, or task cancellation.
pub struct SpoolLeaseGuard {
    entry: Arc<ArtifactEntry>,
}

impl SpoolLeaseGuard {
    pub fn entry(&self) -> &Arc<ArtifactEntry> {
        &self.entry
    }
}

impl Drop for SpoolLeaseGuard {
    fn drop(&mut self) {
        let prev = self
            .entry
            .active_stream_leases
            .fetch_sub(1, Ordering::AcqRel);
        self.entry
            .metrics
            .active_stream_leases
            .fetch_sub(1, Ordering::Relaxed);
        if prev == 1 {
            self.entry.maybe_unlink_spool();
        }
    }
}

/// Cancellation-safe RAII guard held by an active `PUT /upload` handler.
/// If the upload future is dropped (e.g. abrupt TCP disconnect mid-PUT) before `disarm()` is
/// called, `Drop` unconditionally transitions the entry to `Failed` so stalled downloaders wake
/// immediately with an error instead of hanging or observing silent EOF.
pub struct UploadSessionGuard {
    entry: Arc<ArtifactEntry>,
    completed: bool,
}

impl UploadSessionGuard {
    pub fn new(entry: Arc<ArtifactEntry>) -> Self {
        Self {
            entry,
            completed: false,
        }
    }

    pub fn disarm(&mut self) {
        self.completed = true;
    }
}

impl Drop for UploadSessionGuard {
    fn drop(&mut self) {
        if !self.completed {
            warn!(key = %self.entry.key, "upload handler dropped prematurely; failing entry");
            self.entry
                .mark_failed("uploader disconnected before completing upload");
        }
    }
}

#[derive(Debug, Default)]
pub struct ArtifactMetrics {
    pub uploads_started: AtomicU64,
    pub uploads_completed: AtomicU64,
    pub uploads_failed: AtomicU64,
    pub stream_downloads_started: AtomicU64,
    pub r2_redirects_served: AtomicU64,
    pub active_stream_leases: AtomicUsize,
    pub spool_bytes_live: AtomicU64,
    pub spools_unlinked: AtomicU64,
    pub reader_stall_waits: AtomicU64,
}

impl ArtifactMetrics {
    pub fn add_spool_bytes(&self, n: u64) {
        self.spool_bytes_live.fetch_add(n, Ordering::Relaxed);
    }

    pub fn sub_spool_bytes(&self, n: u64) {
        let mut cur = self.spool_bytes_live.load(Ordering::Relaxed);
        while let Err(next) = self.spool_bytes_live.compare_exchange_weak(
            cur,
            cur.saturating_sub(n),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = next;
        }
    }

    pub fn snapshot(&self) -> ArtifactMetricsSnapshot {
        ArtifactMetricsSnapshot {
            uploads_started: self.uploads_started.load(Ordering::Relaxed),
            uploads_completed: self.uploads_completed.load(Ordering::Relaxed),
            uploads_failed: self.uploads_failed.load(Ordering::Relaxed),
            stream_downloads_started: self.stream_downloads_started.load(Ordering::Relaxed),
            r2_redirects_served: self.r2_redirects_served.load(Ordering::Relaxed),
            active_stream_leases: self.active_stream_leases.load(Ordering::Relaxed),
            spool_bytes_live: self.spool_bytes_live.load(Ordering::Relaxed),
            spools_unlinked: self.spools_unlinked.load(Ordering::Relaxed),
            reader_stall_waits: self.reader_stall_waits.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactMetricsSnapshot {
    pub uploads_started: u64,
    pub uploads_completed: u64,
    pub uploads_failed: u64,
    pub stream_downloads_started: u64,
    pub r2_redirects_served: u64,
    pub active_stream_leases: usize,
    pub spool_bytes_live: u64,
    pub spools_unlinked: u64,
    pub reader_stall_waits: u64,
}

pub enum ResolveOutcome {
    RedirectR2 {
        key: String,
        url: String,
        size_bytes: u64,
        sha256: Option<String>,
        expires_in_secs: u64,
    },
    StreamSpool {
        guard: SpoolLeaseGuard,
        content_type: String,
        expected_size: Option<u64>,
        written_bytes: u64,
        phase: ArtifactPhase,
    },
}

pub struct ArtifactRegistry {
    pub config: RegistryConfig,
    pub entries: RwLock<HashMap<String, Arc<ArtifactEntry>>>,
    pub store: Arc<dyn ObjectStore>,
    pub metrics: Arc<ArtifactMetrics>,
    pub stats: Arc<ServiceStats>,
}

impl ArtifactRegistry {
    pub async fn new(
        config: RegistryConfig,
        store: Arc<dyn ObjectStore>,
    ) -> Result<Self, SpoolError> {
        tokio::fs::create_dir_all(&config.spool_dir).await?;
        // Clean up any orphaned `.spool` files from a prior crashed server instance.
        let mut rd = tokio::fs::read_dir(&config.spool_dir).await?;
        while let Some(ent) = rd.next_entry().await? {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) == Some("spool") {
                let _ = tokio::fs::remove_file(&path).await;
            }
        }
        Ok(Self {
            config,
            entries: RwLock::new(HashMap::new()),
            store,
            metrics: Arc::new(ArtifactMetrics::new_default()),
            stats: Arc::new(ServiceStats::new()),
        })
    }

    pub fn metrics_snapshot(&self) -> ArtifactMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Register an artifact in `Pending` state so downloaders can immediately attach and stall.
    pub async fn register(
        &self,
        raw_key: &str,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        ttl_secs: Option<u64>,
        content_type: Option<String>,
    ) -> Result<Arc<ArtifactEntry>, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        if let Some(sz) = expected_size {
            if sz > self.config.max_artifact_bytes {
                return Err(SpoolError::PayloadTooLarge {
                    max_bytes: self.config.max_artifact_bytes,
                });
            }
        }
        let norm_sha = match expected_sha256 {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };
        let ttl = clamp_ttl(
            ttl_secs,
            self.config.default_ttl_secs,
            self.config.max_ttl_secs,
        );
        let now_utc = Utc::now();
        let expires_at = now_utc + chrono::Duration::seconds(ttl as i64);
        let content_type = content_type.unwrap_or_else(|| "application/octet-stream".to_string());

        let mut map = self.entries.write().await;
        if let Some(existing) = map.get(&key) {
            let st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.phase {
                ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing => {
                    return Err(SpoolError::Conflict(key));
                }
                ArtifactPhase::Ready => {
                    // Idempotent re-register if matching digest, otherwise conflict.
                    if let (Some(req_sha), Some(cur_sha)) = (&norm_sha, &st.sha256) {
                        if req_sha == cur_sha {
                            return Ok(existing.clone());
                        }
                    }
                    return Err(SpoolError::Conflict(key));
                }
                ArtifactPhase::Failed => {
                    // Replace failed entry with a brand-new spool file.
                }
            }
        }

        let spool_id = Uuid::new_v4().to_string();
        let upload_id = Uuid::new_v4().to_string();
        let spool_path = self.config.spool_dir.join(format!("{spool_id}.spool"));
        let init_prog = UploadProgress {
            phase: ArtifactPhase::Pending,
            written_bytes: 0,
            expected_size,
            final_size: None,
            sha256: norm_sha.clone(),
            error: None,
        };
        let (progress_tx, _) = watch::channel(init_prog);
        let entry = Arc::new(ArtifactEntry {
            key: key.clone(),
            spool_id,
            spool_path,
            state: Mutex::new(EntryState {
                phase: ArtifactPhase::Pending,
                upload_id,
                content_type,
                expected_size,
                expected_sha256: norm_sha,
                written_bytes: 0,
                final_size: None,
                sha256: None,
                error: None,
                created_at: now_utc,
                expires_at,
                last_activity: Instant::now(),
                r2_committed: false,
                spool_present: false,
                reservations: HashMap::new(),
            }),
            progress_tx,
            active_stream_leases: AtomicUsize::new(0),
            spool_unlinked: AtomicBool::new(false),
            metrics: self.metrics.clone(),
            stats: self.stats.clone(),
        });
        map.insert(key, entry.clone());
        Ok(entry)
    }

    /// Begin streaming an upload for `raw_key`. Works whether `register` was called beforehand
    /// (transitions `Pending -> Uploading`) or not (auto-creates an `Uploading` entry).
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_upload(
        &self,
        raw_key: &str,
        upload_id_header: Option<&str>,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
        ttl_secs: Option<u64>,
        content_type: Option<String>,
    ) -> Result<(Arc<ArtifactEntry>, File, UploadSessionGuard), SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        if let Some(sz) = expected_size {
            if sz > self.config.max_artifact_bytes {
                return Err(SpoolError::PayloadTooLarge {
                    max_bytes: self.config.max_artifact_bytes,
                });
            }
        }
        let norm_sha = match expected_sha256 {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };

        // Check/transition existing entry or create a new one.
        let entry = {
            let mut map = self.entries.write().await;
            if let Some(existing) = map.get(&key).cloned() {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                match st.phase {
                    ArtifactPhase::Pending => {
                        if let Some(req_id) = upload_id_header {
                            if req_id != st.upload_id {
                                return Err(SpoolError::Conflict(format!(
                                    "upload_id mismatch for {key}"
                                )));
                            }
                        }
                        if expected_size.is_some() {
                            st.expected_size = expected_size;
                        }
                        if norm_sha.is_some() {
                            st.expected_sha256 = norm_sha;
                        }
                        if let Some(ct) = content_type {
                            st.content_type = ct;
                        }
                        st.phase = ArtifactPhase::Uploading;
                        st.spool_present = true;
                        st.last_activity = Instant::now();
                        let prog = UploadProgress {
                            phase: ArtifactPhase::Uploading,
                            written_bytes: 0,
                            expected_size: st.expected_size,
                            final_size: None,
                            sha256: st.expected_sha256.clone(),
                            error: None,
                        };
                        let _ = existing.progress_tx.send_replace(prog);
                        drop(st);
                        existing
                    }
                    ArtifactPhase::Uploading | ArtifactPhase::Committing | ArtifactPhase::Ready => {
                        return Err(SpoolError::Conflict(key));
                    }
                    ArtifactPhase::Failed => {
                        drop(st);
                        let fresh = self.make_uploading_entry(
                            &key,
                            expected_size,
                            norm_sha,
                            ttl_secs,
                            content_type,
                        );
                        map.insert(key.clone(), fresh.clone());
                        fresh
                    }
                }
            } else {
                let fresh = self.make_uploading_entry(
                    &key,
                    expected_size,
                    norm_sha,
                    ttl_secs,
                    content_type,
                );
                map.insert(key.clone(), fresh.clone());
                fresh
            }
        };

        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&entry.spool_path)
            .await
            .map_err(|e| {
                entry.mark_failed(format!("failed to create spool file: {e}"));
                SpoolError::Io(e)
            })?;

        self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
        self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
        let guard = UploadSessionGuard::new(entry.clone());
        Ok((entry, file, guard))
    }

    fn make_uploading_entry(
        &self,
        key: &str,
        expected_size: Option<u64>,
        expected_sha256: Option<String>,
        ttl_secs: Option<u64>,
        content_type: Option<String>,
    ) -> Arc<ArtifactEntry> {
        let ttl = clamp_ttl(
            ttl_secs,
            self.config.default_ttl_secs,
            self.config.max_ttl_secs,
        );
        let now_utc = Utc::now();
        let expires_at = now_utc + chrono::Duration::seconds(ttl as i64);
        let spool_id = Uuid::new_v4().to_string();
        let upload_id = Uuid::new_v4().to_string();
        let spool_path = self.config.spool_dir.join(format!("{spool_id}.spool"));
        let (progress_tx, _) = watch::channel(UploadProgress {
            phase: ArtifactPhase::Uploading,
            written_bytes: 0,
            expected_size,
            final_size: None,
            sha256: expected_sha256.clone(),
            error: None,
        });
        Arc::new(ArtifactEntry {
            key: key.to_string(),
            spool_id,
            spool_path,
            state: Mutex::new(EntryState {
                phase: ArtifactPhase::Uploading,
                upload_id,
                content_type: content_type
                    .unwrap_or_else(|| "application/octet-stream".to_string()),
                expected_size,
                expected_sha256,
                written_bytes: 0,
                final_size: None,
                sha256: None,
                error: None,
                created_at: now_utc,
                expires_at,
                last_activity: Instant::now(),
                r2_committed: false,
                spool_present: true,
                reservations: HashMap::new(),
            }),
            progress_tx,
            active_stream_leases: AtomicUsize::new(0),
            spool_unlinked: AtomicBool::new(false),
            metrics: self.metrics.clone(),
            stats: self.stats.clone(),
        })
    }

    /// Append a chunk to the spool file, update SHA-256, enforce max size, and wake stalled readers.
    pub async fn append_chunk(
        &self,
        entry: &Arc<ArtifactEntry>,
        file: &mut File,
        hasher: &mut Sha256,
        chunk: &[u8],
    ) -> Result<u64, SpoolError> {
        if chunk.is_empty() {
            return Ok(entry.snapshot_progress().written_bytes);
        }
        // Check if failed concurrently (e.g. janitor stall timeout).
        {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            let next_total = st.written_bytes.saturating_add(chunk.len() as u64);
            if next_total > self.config.max_artifact_bytes {
                drop(st);
                entry.mark_failed("artifact exceeded max_artifact_bytes");
                return Err(SpoolError::PayloadTooLarge {
                    max_bytes: self.config.max_artifact_bytes,
                });
            }
        }

        file.write_all(chunk).await.map_err(|e| {
            entry.mark_failed(format!("spool write error: {e}"));
            SpoolError::Io(e)
        })?;
        // Flush userspace buffer; OS page cache makes bytes immediately readable to other FDs.
        file.flush().await.map_err(|e| {
            entry.mark_failed(format!("spool flush error: {e}"));
            SpoolError::Io(e)
        })?;
        hasher.update(chunk);
        self.metrics.add_spool_bytes(chunk.len() as u64);
        self.stats
            .bytes_uploaded_total
            .fetch_add(chunk.len() as u64, Ordering::Relaxed);

        let new_written = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            st.written_bytes += chunk.len() as u64;
            st.last_activity = Instant::now();
            let prog = UploadProgress {
                phase: ArtifactPhase::Uploading,
                written_bytes: st.written_bytes,
                expected_size: st.expected_size,
                final_size: None,
                sha256: st.expected_sha256.clone(),
                error: None,
            };
            let _ = entry.progress_tx.send_replace(prog);
            st.written_bytes
        };
        Ok(new_written)
    }

    /// Finalize upload after clean EOF: verify size & SHA-256, transition to `Committing`,
    /// commit to R2 (with retries), transition to `Ready`, and unlink spool if no leases remain.
    pub async fn finish_upload(
        &self,
        entry: &Arc<ArtifactEntry>,
        mut file: File,
        hasher: Sha256,
        mut session_guard: UploadSessionGuard,
    ) -> Result<(u64, String, DateTime<Utc>), SpoolError> {
        file.flush().await.map_err(|e| {
            entry.mark_failed(format!("spool flush error at EOF: {e}"));
            SpoolError::Io(e)
        })?;
        drop(file);

        let digest_hex = hex::encode(hasher.finalize());
        let (total_bytes, content_type, expires_at) = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            if let Some(exp_sz) = st.expected_size {
                if st.written_bytes != exp_sz {
                    let actual = st.written_bytes;
                    drop(st);
                    entry.mark_failed(format!(
                        "size mismatch: expected {exp_sz} bytes, got {actual}"
                    ));
                    session_guard.disarm();
                    return Err(SpoolError::SizeMismatch {
                        expected: exp_sz,
                        actual,
                    });
                }
            }
            if let Some(ref exp_sha) = st.expected_sha256 {
                if exp_sha != &digest_hex {
                    let expected = exp_sha.clone();
                    drop(st);
                    entry.mark_failed(format!(
                        "digest mismatch: expected {expected}, got {digest_hex}"
                    ));
                    session_guard.disarm();
                    return Err(SpoolError::DigestMismatch {
                        expected,
                        actual: digest_hex,
                    });
                }
            }

            st.phase = ArtifactPhase::Committing;
            st.final_size = Some(st.written_bytes);
            st.sha256 = Some(digest_hex.clone());
            st.last_activity = Instant::now();
            let prog = UploadProgress {
                phase: ArtifactPhase::Committing,
                written_bytes: st.written_bytes,
                expected_size: Some(st.written_bytes),
                final_size: Some(st.written_bytes),
                sha256: Some(digest_hex.clone()),
                error: None,
            };
            let _ = entry.progress_tx.send_replace(prog);
            (st.written_bytes, st.content_type.clone(), st.expires_at)
        };

        // Pin spool during R2 upload so nothing can unlink it while committing.
        let _commit_pin = self.pin_entry(entry);

        // Commit spool file to Cloudflare R2 with retry/backoff.
        let mut last_err = None;
        for attempt in 0..=self.config.r2_commit_retries {
            if attempt > 0 {
                tokio::time::sleep(self.config.r2_commit_retry_backoff * (attempt as u32)).await;
            }
            match self
                .store
                .put_file(
                    &entry.key,
                    &entry.spool_path,
                    total_bytes,
                    &content_type,
                    &digest_hex,
                    expires_at,
                )
                .await
            {
                Ok(()) => {
                    last_err = None;
                    break;
                }
                Err(e) => {
                    self.stats.r2_commit_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        key = %entry.key,
                        attempt,
                        error = %e,
                        "R2 commit attempt failed"
                    );
                    last_err = Some(e);
                }
            }
        }

        if let Some(err) = last_err {
            entry.mark_failed(format!("R2 commit failed: {err}"));
            session_guard.disarm();
            return Err(SpoolError::Store(err));
        }

        // Transition Committing -> Ready!
        {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.phase = ArtifactPhase::Ready;
            st.r2_committed = true;
            st.last_activity = Instant::now();
            let prog = UploadProgress {
                phase: ArtifactPhase::Ready,
                written_bytes: total_bytes,
                expected_size: Some(total_bytes),
                final_size: Some(total_bytes),
                sha256: Some(digest_hex.clone()),
                error: None,
            };
            let _ = entry.progress_tx.send_replace(prog);
        }

        session_guard.disarm();
        self.metrics
            .uploads_completed
            .fetch_add(1, Ordering::Relaxed);
        self.stats.uploads_completed.fetch_add(1, Ordering::Relaxed);
        info!(key = %entry.key, bytes = total_bytes, sha256 = %digest_hex, "artifact committed to R2");

        // Dropping `_commit_pin` decrements `active_stream_leases` and automatically
        // unlinks the local spool if no streaming downloaders are currently reading it!
        drop(_commit_pin);
        Ok((total_bytes, digest_hex, expires_at))
    }

    fn pin_entry(&self, entry: &Arc<ArtifactEntry>) -> SpoolLeaseGuard {
        entry.active_stream_leases.fetch_add(1, Ordering::AcqRel);
        self.metrics
            .active_stream_leases
            .fetch_add(1, Ordering::Relaxed);
        SpoolLeaseGuard {
            entry: entry.clone(),
        }
    }

    /// Look up an entry in memory, or hydrate a `Ready` entry from R2 on a miss (restart resilience).
    pub async fn lookup_or_hydrate(&self, raw_key: &str) -> Result<Arc<ArtifactEntry>, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;

        if let Some(ent) = self.entries.read().await.get(&key).cloned() {
            return Ok(ent);
        }

        // Cache miss in memory: check R2 via HEAD (handles Render restarts seamlessly!).
        if let Some(head) = self.store.head_object(&key).await? {
            if let Some(exp) = head.expires_at {
                if exp <= Utc::now() {
                    return Err(SpoolError::NotFound(key));
                }
            }
            let now_utc = Utc::now();
            let expires_at = head.expires_at.unwrap_or_else(|| {
                now_utc + chrono::Duration::seconds(self.config.default_ttl_secs as i64)
            });
            let spool_id = Uuid::new_v4().to_string();
            let (progress_tx, _) = watch::channel(UploadProgress {
                phase: ArtifactPhase::Ready,
                written_bytes: head.size_bytes,
                expected_size: Some(head.size_bytes),
                final_size: Some(head.size_bytes),
                sha256: head.sha256.clone(),
                error: None,
            });
            let entry = Arc::new(ArtifactEntry {
                key: key.clone(),
                spool_id,
                spool_path: self.config.spool_dir.join("hydrated-none.spool"),
                state: Mutex::new(EntryState {
                    phase: ArtifactPhase::Ready,
                    upload_id: "hydrated-r2".into(),
                    content_type: head
                        .content_type
                        .unwrap_or_else(|| "application/octet-stream".into()),
                    expected_size: Some(head.size_bytes),
                    expected_sha256: head.sha256.clone(),
                    written_bytes: head.size_bytes,
                    final_size: Some(head.size_bytes),
                    sha256: head.sha256,
                    error: None,
                    created_at: head.last_modified.unwrap_or(now_utc),
                    expires_at,
                    last_activity: Instant::now(),
                    r2_committed: true,
                    spool_present: false,
                    reservations: HashMap::new(),
                }),
                progress_tx,
                active_stream_leases: AtomicUsize::new(0),
                spool_unlinked: AtomicBool::new(true),
                metrics: self.metrics.clone(),
                stats: self.stats.clone(),
            });
            let mut map = self.entries.write().await;
            let inserted = map.entry(key).or_insert_with(|| entry).clone();
            return Ok(inserted);
        }

        Err(SpoolError::NotFound(key))
    }

    /// Issue a lease reservation (`POST /v1/artifacts/{key}/lease`):
    /// - If `Ready`: returns `RedirectR2` with a fresh presigned R2 GET URL.
    /// - If `Pending | Uploading | Committing`: records a time-bounded reservation pinning the spool.
    pub async fn acquire_lease_reservation(
        &self,
        raw_key: &str,
    ) -> Result<crate::protocol::LeaseResponse, SpoolError> {
        let entry = self.lookup_or_hydrate(raw_key).await?;
        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.phase {
            ArtifactPhase::Ready => {
                let size_bytes = st.final_size.unwrap_or(st.written_bytes);
                let sha256 = st.sha256.clone();
                drop(st);
                let url = self
                    .store
                    .presign_get_url(&entry.key, self.config.presign_ttl_secs)?;
                self.metrics
                    .r2_redirects_served
                    .fetch_add(1, Ordering::Relaxed);
                self.stats
                    .r2_redirects_granted
                    .fetch_add(1, Ordering::Relaxed);
                Ok(crate::protocol::LeaseResponse::RedirectR2 {
                    key: entry.key.clone(),
                    url,
                    size_bytes,
                    sha256,
                    expires_in_secs: self.config.presign_ttl_secs,
                })
            }
            ArtifactPhase::Failed => Err(SpoolError::UploadFailed(
                st.error.clone().unwrap_or_else(|| "upload failed".into()),
            )),
            ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing => {
                let lease_id = Uuid::new_v4().to_string();
                st.reservations.insert(
                    lease_id.clone(),
                    Instant::now() + self.config.lease_reservation_ttl,
                );
                let stream_url = format!("/v1/stream/{}?lease={lease_id}", entry.key);
                Ok(crate::protocol::LeaseResponse::StreamLease {
                    key: entry.key.clone(),
                    lease_id,
                    stream_url,
                    state: st.phase,
                    written_bytes: st.written_bytes,
                    expected_bytes: st.expected_size,
                    sha256: st.sha256.clone().or_else(|| st.expected_sha256.clone()),
                    lease_ttl_secs: self.config.lease_reservation_ttl.as_secs(),
                })
            }
        }
    }

    /// Resolve a download request (`GET /v1/artifacts/{key}` or `/stream`):
    /// Atomically either returns a presigned R2 redirect (if `Ready` and not forced to a valid hot spool)
    /// OR acquires a `SpoolLeaseGuard` while holding `entry.state`, guaranteeing zero `ENOENT` races!
    pub async fn resolve_download(
        &self,
        raw_key: &str,
        lease_id: Option<&str>,
    ) -> Result<ResolveOutcome, SpoolError> {
        let entry = self.lookup_or_hydrate(raw_key).await?;
        let outcome = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            // Consume explicit reservation if provided (even if entry transitioned to Ready while client was connecting!).
            let had_valid_reservation = match lease_id {
                Some(lid) => {
                    let now = Instant::now();
                    st.reservations.retain(|_, dl| *dl > now);
                    st.reservations.remove(lid).is_some()
                }
                None => false,
            };

            match st.phase {
                ArtifactPhase::Ready => {
                    // If client had an explicit lease AND the spool is still present, we can still
                    // redirect to R2 (which is even faster and immediately frees the spool!).
                    let _ = had_valid_reservation;
                    let size_bytes = st.final_size.unwrap_or(st.written_bytes);
                    let sha256 = st.sha256.clone();
                    drop(st);
                    entry.maybe_unlink_spool();
                    let url = self
                        .store
                        .presign_get_url(&entry.key, self.config.presign_ttl_secs)?;
                    self.metrics
                        .r2_redirects_served
                        .fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .r2_redirects_granted
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(ResolveOutcome::RedirectR2 {
                        key: entry.key.clone(),
                        url,
                        size_bytes,
                        sha256,
                        expires_in_secs: self.config.presign_ttl_secs,
                    });
                }
                ArtifactPhase::Failed => {
                    return Err(SpoolError::UploadFailed(
                        st.error.clone().unwrap_or_else(|| "upload failed".into()),
                    ));
                }
                ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing => {
                    // Increment active_stream_leases WHILE holding `entry.state` lock!
                    // This guarantees the spool cannot be unlinked before this reader finishes.
                    entry.active_stream_leases.fetch_add(1, Ordering::AcqRel);
                    self.metrics
                        .active_stream_leases
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics
                        .stream_downloads_started
                        .fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .stream_leases_granted
                        .fetch_add(1, Ordering::Relaxed);
                    let guard = SpoolLeaseGuard {
                        entry: entry.clone(),
                    };
                    ResolveOutcome::StreamSpool {
                        guard,
                        content_type: st.content_type.clone(),
                        expected_size: st.final_size.or(st.expected_size),
                        written_bytes: st.written_bytes,
                        phase: st.phase,
                    }
                }
            }
        };
        Ok(outcome)
    }

    /// Delete an artifact from the in-memory index, local spool (once leases drain), and R2.
    pub async fn delete_artifact(&self, raw_key: &str) -> Result<bool, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        let removed = self.entries.write().await.remove(&key);
        if let Some(ref entry) = removed {
            entry.mark_failed("artifact deleted");
            entry.maybe_unlink_spool();
        }
        let r2_existed = self.store.head_object(&key).await?.is_some();
        if r2_existed {
            self.store.delete_object(&key).await?;
        }
        Ok(removed.is_some() || r2_existed)
    }
}

impl ArtifactMetrics {
    pub fn new_default() -> Self {
        Self::default()
    }
}

/// Async byte stream reading sequentially from a pinned disk spool, stalling cleanly
/// on `watch::Receiver<UploadProgress>` whenever it catches up to the uploader.
pub struct SpoolByteStream {
    inner: Pin<Box<dyn Stream<Item = Result<Bytes, io::Error>> + Send>>,
}

impl SpoolByteStream {
    pub fn new(
        guard: SpoolLeaseGuard,
        range: Option<ByteRange>,
        reader_stall_timeout: Duration,
    ) -> Self {
        let stream = futures::stream::try_unfold(
            StreamState {
                guard,
                file: None,
                progress_rx: None,
                offset: range.map(|r| r.start).unwrap_or(0),
                end_inclusive: range.and_then(|r| r.end_inclusive),
                stall_timeout: reader_stall_timeout,
                seek_needed: range.map(|r| r.start > 0).unwrap_or(false),
            },
            |mut st| async move {
                let entry = st.guard.entry().clone();
                if st.progress_rx.is_none() {
                    st.progress_rx = Some(entry.progress_tx.subscribe());
                }

                loop {
                    if let Some(end) = st.end_inclusive {
                        if st.offset > end {
                            return Ok(None);
                        }
                    }

                    let progress = {
                        let rx = st.progress_rx.as_mut().expect("initialized");
                        rx.borrow_and_update().clone()
                    };

                    if progress.phase == ArtifactPhase::Failed {
                        let msg = progress
                            .error
                            .unwrap_or_else(|| "artifact upload failed".into());
                        return Err(io::Error::new(io::ErrorKind::BrokenPipe, msg));
                    }

                    if st.offset < progress.written_bytes {
                        // Open spool file lazily once at least 1 byte has been written.
                        if st.file.is_none() {
                            let f = File::open(&entry.spool_path).await?;
                            st.file = Some(f);
                        }
                        let file = st.file.as_mut().expect("opened");
                        if st.seek_needed {
                            file.seek(io::SeekFrom::Start(st.offset)).await?;
                            st.seek_needed = false;
                        }
                        let mut to_read = (progress.written_bytes - st.offset) as usize;
                        to_read = to_read.min(STREAM_CHUNK_SIZE);
                        if let Some(end) = st.end_inclusive {
                            let rem = (end - st.offset + 1) as usize;
                            to_read = to_read.min(rem);
                        }
                        let mut buf = vec![0u8; to_read];
                        let n = file.read(&mut buf).await?;
                        if n == 0 {
                            // Writer updated counter right before OS visibility? Yield briefly.
                            tokio::task::yield_now().await;
                            continue;
                        }
                        buf.truncate(n);
                        st.offset += n as u64;
                        entry
                            .stats
                            .bytes_streamed_total
                            .fetch_add(n as u64, Ordering::Relaxed);
                        return Ok(Some((Bytes::from(buf), st)));
                    }

                    // Caught up to `written_bytes`. Check if upload is finished!
                    if matches!(
                        progress.phase,
                        ArtifactPhase::Committing | ArtifactPhase::Ready
                    ) {
                        let final_sz = progress.final_size.unwrap_or(progress.written_bytes);
                        if st.offset >= final_sz {
                            return Ok(None);
                        }
                        // Otherwise re-loop to read the remaining bytes already on disk.
                        continue;
                    }

                    // Upload still Pending or Uploading: stall cleanly awaiting progress notification!
                    entry
                        .metrics
                        .reader_stall_waits
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(key = %entry.key, offset = st.offset, "reader stalling for uploader bytes");
                    let rx = st.progress_rx.as_mut().expect("initialized");
                    match tokio::time::timeout(st.stall_timeout, rx.changed()).await {
                        Ok(Ok(())) => continue,
                        Ok(Err(_)) => {
                            return Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "upload channel closed unexpectedly",
                            ));
                        }
                        Err(_) => {
                            return Err(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "timed out waiting for uploader to send more bytes",
                            ));
                        }
                    }
                }
            },
        );

        Self {
            inner: Box::pin(stream),
        }
    }
}

struct StreamState {
    guard: SpoolLeaseGuard,
    file: Option<File>,
    progress_rx: Option<watch::Receiver<UploadProgress>>,
    offset: u64,
    end_inclusive: Option<u64>,
    stall_timeout: Duration,
    seek_needed: bool,
}

impl Stream for SpoolByteStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}
