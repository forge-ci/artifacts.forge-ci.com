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
use futures::{Stream, StreamExt};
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
    UploadChunkResponse, UploadCompleteResponse, DEFAULT_TTL_SECS, MAX_TTL_SECS,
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
    #[error("offset mismatch: expected {expected_offset}, got {got_offset}")]
    OffsetMismatch {
        expected_offset: u64,
        got_offset: u64,
    },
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
    #[error("upload stream interrupted: {0}")]
    StreamInterrupted(String),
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
            pending_timeout: Duration::from_secs(900),
            upload_stall_timeout: Duration::from_secs(300),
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
    /// Whether this upload session uses multi-request chunked endpoints (`POST /v1/upload-chunk`).
    pub is_chunked: bool,
    /// Lease reservations acquired via `POST /lease` before `GET /stream` attaches.
    pub reservations: HashMap<String, Instant>,
}

/// Active file handle and rolling SHA-256 hasher for multi-request chunked uploads
/// (`POST /v1/upload-chunk/{key}` + `POST /v1/upload-complete/{key}`).
pub struct ChunkedWriter {
    pub upload_id: String,
    pub file: File,
    pub hasher: Sha256,
}

pub struct ArtifactEntry {
    pub key: String,
    pub spool_id: String,
    pub spool_path: PathBuf,
    pub state: Mutex<EntryState>,
    pub chunked_writer: tokio::sync::Mutex<Option<ChunkedWriter>>,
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
            if let Ok(mut w) = self.chunked_writer.try_lock() {
                *w = None;
            }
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

pub struct ChunkUploadParams<'a> {
    pub raw_key: &'a str,
    pub upload_id: Option<&'a str>,
    pub offset: u64,
    pub expected_size: Option<u64>,
    pub expected_sha256: Option<&'a str>,
    pub ttl_secs: Option<u64>,
    pub content_type: Option<String>,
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
                is_chunked: false,
                reservations: HashMap::new(),
            }),
            chunked_writer: tokio::sync::Mutex::new(None),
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
                        st.is_chunked = false;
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
                            false,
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
                    false,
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
        is_chunked: bool,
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
                spool_present: !is_chunked,
                is_chunked,
                reservations: HashMap::new(),
            }),
            chunked_writer: tokio::sync::Mutex::new(None),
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

        if let Err(err) = self
            .commit_spool_to_r2(entry, total_bytes, &content_type, &digest_hex, expires_at)
            .await
        {
            entry.mark_failed(format!("R2 commit failed: {err}"));
            session_guard.disarm();
            return Err(SpoolError::Store(err));
        }

        // Transition Committing -> Ready!
        self.mark_entry_ready(entry, total_bytes, &digest_hex);
        session_guard.disarm();

        // Dropping `_commit_pin` decrements `active_stream_leases` and automatically
        // unlinks the local spool if no streaming downloaders are currently reading it!
        drop(_commit_pin);
        Ok((total_bytes, digest_hex, expires_at))
    }

    async fn commit_spool_to_r2(
        &self,
        entry: &Arc<ArtifactEntry>,
        total_bytes: u64,
        content_type: &str,
        digest_hex: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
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
                    content_type,
                    digest_hex,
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
        match last_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn mark_entry_ready(&self, entry: &Arc<ArtifactEntry>, total_bytes: u64, digest_hex: &str) {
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
                sha256: Some(digest_hex.to_string()),
                error: None,
            };
            let _ = entry.progress_tx.send_replace(prog);
        }
        self.metrics
            .uploads_completed
            .fetch_add(1, Ordering::Relaxed);
        self.stats.uploads_completed.fetch_add(1, Ordering::Relaxed);
        info!(key = %entry.key, bytes = total_bytes, sha256 = %digest_hex, "artifact committed to R2");
    }

    /// Append a chunk slice to a multi-request streaming upload (`POST /v1/upload-chunk/{key}`).
    pub async fn upload_chunk(
        &self,
        params: ChunkUploadParams<'_>,
        chunk: &[u8],
    ) -> Result<UploadChunkResponse, SpoolError> {
        let bytes = Bytes::copy_from_slice(chunk);
        let stream = futures::stream::iter([Ok::<Bytes, std::io::Error>(bytes)]);
        self.upload_chunk_stream(params, stream, self.config.upload_stall_timeout)
            .await
    }

    /// Stream an HTTP chunk body into a multi-request streaming upload (`POST /v1/upload-chunk/{key}`).
    /// - On `offset == 0`, transitions `Pending -> Uploading` (or creates a new entry if `upload_id` is absent),
    ///   opens the spool file lazily under the entry's chunked writer lock, and increments `uploads_started` once.
    /// - On `offset == written_bytes`, streams each frame directly to the spool file, updates rolling SHA-256,
    ///   enforces `max_artifact_bytes` (`413` + fail + unlink), updates `last_activity`, and notifies stalled readers immediately.
    /// - On `offset < written_bytes && offset + chunk_len <= written_bytes`, drains without duplicating and returns `deduplicated: true`.
    /// - On gaps (`offset > written_bytes`) or partially overlapping unaligned retries, returns `OffsetMismatch` (`409 Conflict`).
    pub async fn upload_chunk_stream<S, E>(
        &self,
        params: ChunkUploadParams<'_>,
        mut stream: S,
        frame_timeout: Duration,
    ) -> Result<UploadChunkResponse, SpoolError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let key = validate_artifact_key(params.raw_key)
            .map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        if let Some(sz) = params.expected_size {
            if sz > self.config.max_artifact_bytes {
                return Err(SpoolError::PayloadTooLarge {
                    max_bytes: self.config.max_artifact_bytes,
                });
            }
        }
        let norm_sha = match params.expected_sha256 {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };

        // 1. Resolve or initialize entry under registry write lock.
        enum LookupResult {
            Active(Arc<ArtifactEntry>),
            AlreadyFinished {
                upload_id: String,
                written_bytes: u64,
            },
        }

        let lookup = {
            let mut map = self.entries.write().await;
            if let Some(existing) = map.get(&key).cloned() {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                match st.phase {
                    ArtifactPhase::Pending => {
                        if let Some(req_id) = params.upload_id {
                            if req_id != st.upload_id {
                                return Err(SpoolError::Conflict(format!(
                                    "upload_id mismatch for {key}"
                                )));
                            }
                        }
                        if params.offset != 0 {
                            return Err(SpoolError::OffsetMismatch {
                                expected_offset: 0,
                                got_offset: params.offset,
                            });
                        }
                        if params.expected_size.is_some() {
                            st.expected_size = params.expected_size;
                        }
                        if norm_sha.is_some() {
                            st.expected_sha256 = norm_sha;
                        }
                        if let Some(ct) = params.content_type {
                            st.content_type = ct;
                        }
                        st.phase = ArtifactPhase::Uploading;
                        st.is_chunked = true;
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
                        LookupResult::Active(existing)
                    }
                    ArtifactPhase::Uploading => {
                        if let Some(req_id) = params.upload_id {
                            if req_id != st.upload_id {
                                return Err(SpoolError::Conflict(format!(
                                    "upload_id mismatch for {key}"
                                )));
                            }
                        }
                        if !st.is_chunked {
                            return Err(SpoolError::Conflict(format!(
                                "active upload for {key} is not a chunked session"
                            )));
                        }
                        drop(st);
                        LookupResult::Active(existing)
                    }
                    ArtifactPhase::Committing | ArtifactPhase::Ready => {
                        let same_upload = params.upload_id == Some(st.upload_id.as_str());
                        if !same_upload || params.offset > st.written_bytes {
                            return Err(SpoolError::Conflict(key));
                        }
                        LookupResult::AlreadyFinished {
                            upload_id: st.upload_id.clone(),
                            written_bytes: st.written_bytes,
                        }
                    }
                    ArtifactPhase::Failed => {
                        if params.offset == 0 && params.upload_id.is_none() {
                            drop(st);
                            let fresh = self.make_uploading_entry(
                                &key,
                                params.expected_size,
                                norm_sha,
                                params.ttl_secs,
                                params.content_type,
                                true,
                            );
                            map.insert(key.clone(), fresh.clone());
                            LookupResult::Active(fresh)
                        } else {
                            return Err(SpoolError::UploadFailed(
                                st.error.clone().unwrap_or_else(|| "upload failed".into()),
                            ));
                        }
                    }
                }
            } else if params.offset == 0 && params.upload_id.is_none() {
                let fresh = self.make_uploading_entry(
                    &key,
                    params.expected_size,
                    norm_sha,
                    params.ttl_secs,
                    params.content_type,
                    true,
                );
                map.insert(key.clone(), fresh.clone());
                LookupResult::Active(fresh)
            } else {
                return Err(SpoolError::NotFound(key));
            }
        };

        let entry = match lookup {
            LookupResult::Active(e) => e,
            LookupResult::AlreadyFinished {
                upload_id,
                written_bytes,
            } => {
                let drained = self.drain_chunk_len(&mut stream, frame_timeout).await?;
                if params.offset.saturating_add(drained) <= written_bytes {
                    return Ok(UploadChunkResponse {
                        key,
                        upload_id,
                        written_bytes,
                        deduplicated: true,
                    });
                }
                return Err(SpoolError::Conflict(key));
            }
        };

        // 2. Serialize all chunk writes & completion on this entry via `chunked_writer`.
        let mut writer_guard = entry.chunked_writer.lock().await;

        // 3. Re-check phase & offset under `writer_guard`.
        enum LockedState {
            Active {
                written_bytes: u64,
                upload_id: String,
            },
            AlreadyFinished {
                written_bytes: u64,
                upload_id: String,
            },
        }

        let locked_state = {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.phase {
                ArtifactPhase::Failed => {
                    *writer_guard = None;
                    return Err(SpoolError::UploadFailed(
                        st.error.clone().unwrap_or_else(|| "upload failed".into()),
                    ));
                }
                ArtifactPhase::Committing | ArtifactPhase::Ready => {
                    if params.offset > st.written_bytes {
                        return Err(SpoolError::Conflict(key));
                    }
                    LockedState::AlreadyFinished {
                        written_bytes: st.written_bytes,
                        upload_id: st.upload_id.clone(),
                    }
                }
                ArtifactPhase::Pending | ArtifactPhase::Uploading => {
                    if !st.is_chunked {
                        return Err(SpoolError::Conflict(format!(
                            "active upload for {key} is not a chunked session"
                        )));
                    }
                    LockedState::Active {
                        written_bytes: st.written_bytes,
                        upload_id: st.upload_id.clone(),
                    }
                }
            }
        };

        let (written_bytes, upload_id) = match locked_state {
            LockedState::Active {
                written_bytes,
                upload_id,
            } => (written_bytes, upload_id),
            LockedState::AlreadyFinished {
                written_bytes,
                upload_id,
            } => {
                drop(writer_guard);
                let drained = self.drain_chunk_len(&mut stream, frame_timeout).await?;
                if params.offset.saturating_add(drained) <= written_bytes {
                    return Ok(UploadChunkResponse {
                        key,
                        upload_id,
                        written_bytes,
                        deduplicated: true,
                    });
                }
                return Err(SpoolError::Conflict(key));
            }
        };

        if params.offset > written_bytes {
            return Err(SpoolError::OffsetMismatch {
                expected_offset: written_bytes,
                got_offset: params.offset,
            });
        }
        if params.offset < written_bytes {
            // Release lock while draining duplicate retry body so concurrent calls aren't blocked.
            drop(writer_guard);
            let chunk_len = self.drain_chunk_len(&mut stream, frame_timeout).await?;
            if params.offset.saturating_add(chunk_len) <= written_bytes {
                return Ok(UploadChunkResponse {
                    key,
                    upload_id,
                    written_bytes,
                    deduplicated: true,
                });
            }
            return Err(SpoolError::OffsetMismatch {
                expected_offset: written_bytes,
                got_offset: params.offset,
            });
        }

        // 4. Lazily initialize the spool file & rolling hasher exactly once at offset 0.
        if writer_guard.is_none() {
            if written_bytes != 0 {
                return Err(SpoolError::Conflict(format!(
                    "chunked writer missing at non-zero offset for {key}"
                )));
            }
            let file = match OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&entry.spool_path)
                .await
            {
                Ok(f) => f,
                Err(e) => {
                    drop(writer_guard);
                    entry.mark_failed(format!("failed to create spool file: {e}"));
                    return Err(SpoolError::Io(e));
                }
            };
            {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.phase == ArtifactPhase::Failed {
                    return Err(SpoolError::UploadFailed(
                        st.error.clone().unwrap_or_else(|| "upload failed".into()),
                    ));
                }
                st.spool_present = true;
            }
            *writer_guard = Some(ChunkedWriter {
                upload_id: upload_id.clone(),
                file,
                hasher: Sha256::new(),
            });
            self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
            self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
        }

        // 5. Stream frames directly to the spool file, updating rolling SHA-256 and waking readers live.
        let mut current_written = written_bytes;
        loop {
            let next_frame = tokio::time::timeout(frame_timeout, stream.next()).await;
            match next_frame {
                Ok(Some(Ok(frame))) => {
                    if frame.is_empty() {
                        continue;
                    }
                    let frame_len = frame.len() as u64;
                    if current_written.saturating_add(frame_len) > self.config.max_artifact_bytes {
                        *writer_guard = None;
                        drop(writer_guard);
                        entry.mark_failed("artifact exceeded max_artifact_bytes");
                        return Err(SpoolError::PayloadTooLarge {
                            max_bytes: self.config.max_artifact_bytes,
                        });
                    }
                    {
                        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.phase == ArtifactPhase::Failed {
                            *writer_guard = None;
                            return Err(SpoolError::UploadFailed(
                                st.error.clone().unwrap_or_else(|| "upload failed".into()),
                            ));
                        }
                    }

                    let writer = writer_guard
                        .as_mut()
                        .expect("chunked writer initialized above");
                    if let Err(e) = writer.file.write_all(&frame).await {
                        *writer_guard = None;
                        drop(writer_guard);
                        entry.mark_failed(format!("spool write error: {e}"));
                        return Err(SpoolError::Io(e));
                    }
                    if let Err(e) = writer.file.flush().await {
                        *writer_guard = None;
                        drop(writer_guard);
                        entry.mark_failed(format!("spool flush error: {e}"));
                        return Err(SpoolError::Io(e));
                    }
                    writer.hasher.update(&frame);
                    self.metrics.add_spool_bytes(frame_len);
                    self.stats
                        .bytes_uploaded_total
                        .fetch_add(frame_len, Ordering::Relaxed);

                    current_written = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.phase == ArtifactPhase::Failed {
                            *writer_guard = None;
                            return Err(SpoolError::UploadFailed(
                                st.error.clone().unwrap_or_else(|| "upload failed".into()),
                            ));
                        }
                        st.written_bytes += frame_len;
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
                }
                Ok(Some(Err(err))) => {
                    // Keep session consistent and alive so the client can retry and re-sync via 409 expected_offset.
                    warn!(key = %entry.key, offset = current_written, error = %err, "chunk HTTP body stream interrupted");
                    return Err(SpoolError::StreamInterrupted(err.to_string()));
                }
                Ok(None) => {
                    // Clean end of chunk body. Touch `last_activity` and publish progress (covers 0-byte chunk too).
                    let final_written = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.phase == ArtifactPhase::Failed {
                            *writer_guard = None;
                            return Err(SpoolError::UploadFailed(
                                st.error.clone().unwrap_or_else(|| "upload failed".into()),
                            ));
                        }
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
                    return Ok(UploadChunkResponse {
                        key,
                        upload_id,
                        written_bytes: final_written,
                        deduplicated: false,
                    });
                }
                Err(_) => {
                    warn!(key = %entry.key, offset = current_written, "timed out waiting for next frame of upload chunk");
                    return Err(SpoolError::UploadStalled);
                }
            }
        }
    }

    async fn drain_chunk_len<S, E>(
        &self,
        stream: &mut S,
        frame_timeout: Duration,
    ) -> Result<u64, SpoolError>
    where
        S: Stream<Item = Result<Bytes, E>> + Unpin,
        E: std::fmt::Display,
    {
        let mut total = 0u64;
        loop {
            match tokio::time::timeout(frame_timeout, stream.next()).await {
                Ok(Some(Ok(frame))) => {
                    total = total.saturating_add(frame.len() as u64);
                    if total > self.config.max_artifact_bytes {
                        return Err(SpoolError::PayloadTooLarge {
                            max_bytes: self.config.max_artifact_bytes,
                        });
                    }
                }
                Ok(Some(Err(err))) => return Err(SpoolError::StreamInterrupted(err.to_string())),
                Ok(None) => return Ok(total),
                Err(_) => return Err(SpoolError::UploadStalled),
            }
        }
    }

    /// Finalize a multi-request chunked upload (`POST /v1/upload-complete/{key}`):
    /// idempotent if already `Ready`, verifies size & SHA-256, commits to R2, and wakes readers.
    pub async fn complete_chunked_upload(
        &self,
        raw_key: &str,
        upload_id_header: Option<&str>,
        expected_size: Option<u64>,
        expected_sha256: Option<&str>,
    ) -> Result<UploadCompleteResponse, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        let norm_sha = match expected_sha256 {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };

        let entry = match self.entries.read().await.get(&key).cloned() {
            Some(e) => e,
            None => self.lookup_or_hydrate(&key).await?,
        };

        let mut writer_guard = entry.chunked_writer.lock().await;

        // Check terminal / pending states before taking writer.
        enum Action {
            AlreadyReady(UploadCompleteResponse),
            FinalizeUploading,
            FinalizeEmptyPending,
        }

        let action = {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.phase {
                ArtifactPhase::Ready => {
                    let uid_matches = upload_id_header.map(|u| u == st.upload_id).unwrap_or(false);
                    let sha_matches = match (&norm_sha, &st.sha256) {
                        (Some(req_sha), Some(cur_sha)) => req_sha == cur_sha,
                        _ => false,
                    };
                    if uid_matches
                        || sha_matches
                        || (upload_id_header.is_none() && norm_sha.is_none())
                    {
                        Action::AlreadyReady(UploadCompleteResponse {
                            key: entry.key.clone(),
                            upload_id: st.upload_id.clone(),
                            state: ArtifactPhase::Ready,
                            size_bytes: st.final_size.unwrap_or(st.written_bytes),
                            sha256: st.sha256.clone().unwrap_or_default(),
                            expires_at: st.expires_at.to_rfc3339(),
                        })
                    } else {
                        return Err(SpoolError::Conflict(key));
                    }
                }
                ArtifactPhase::Failed => {
                    return Err(SpoolError::UploadFailed(
                        st.error.clone().unwrap_or_else(|| "upload failed".into()),
                    ));
                }
                ArtifactPhase::Committing => {
                    return Err(SpoolError::Conflict(format!("{key} is already committing")));
                }
                ArtifactPhase::Pending => {
                    if let Some(req_id) = upload_id_header {
                        if req_id != st.upload_id {
                            return Err(SpoolError::Conflict(format!(
                                "upload_id mismatch for {key}"
                            )));
                        }
                    }
                    Action::FinalizeEmptyPending
                }
                ArtifactPhase::Uploading => {
                    if let Some(req_id) = upload_id_header {
                        if req_id != st.upload_id {
                            return Err(SpoolError::Conflict(format!(
                                "upload_id mismatch for {key}"
                            )));
                        }
                    }
                    Action::FinalizeUploading
                }
            }
        };

        let (mut file, hasher) = match action {
            Action::AlreadyReady(resp) => return Ok(resp),
            Action::FinalizeEmptyPending => {
                let file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&entry.spool_path)
                    .await
                    .map_err(|e| {
                        entry.mark_failed(format!("failed to create empty spool file: {e}"));
                        SpoolError::Io(e)
                    })?;
                {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.spool_present = true;
                }
                self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
                self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
                (file, Sha256::new())
            }
            Action::FinalizeUploading => {
                let Some(writer) = writer_guard.take() else {
                    return Err(SpoolError::Conflict(format!(
                        "no active chunked writer for {key}"
                    )));
                };
                (writer.file, writer.hasher)
            }
        };

        if let Err(e) = file.flush().await {
            drop(file);
            drop(writer_guard);
            entry.mark_failed(format!("spool flush error at complete: {e}"));
            return Err(SpoolError::Io(e));
        }
        drop(file);

        let digest_hex = hex::encode(hasher.finalize());
        let (upload_id, total_bytes, content_type, expires_at) = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            for exp_sz in [st.expected_size, expected_size].into_iter().flatten() {
                if st.written_bytes != exp_sz {
                    let actual = st.written_bytes;
                    drop(st);
                    drop(writer_guard);
                    entry.mark_failed(format!(
                        "size mismatch: expected {exp_sz} bytes, got {actual}"
                    ));
                    return Err(SpoolError::SizeMismatch {
                        expected: exp_sz,
                        actual,
                    });
                }
            }
            let sha_mismatch = [st.expected_sha256.as_ref(), norm_sha.as_ref()]
                .into_iter()
                .flatten()
                .find(|exp_sha| *exp_sha != &digest_hex)
                .cloned();
            if let Some(expected) = sha_mismatch {
                drop(st);
                drop(writer_guard);
                entry.mark_failed(format!(
                    "digest mismatch: expected {expected}, got {digest_hex}"
                ));
                return Err(SpoolError::DigestMismatch {
                    expected,
                    actual: digest_hex,
                });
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
            (
                st.upload_id.clone(),
                st.written_bytes,
                st.content_type.clone(),
                st.expires_at,
            )
        };

        let _commit_pin = self.pin_entry(&entry);

        if let Err(err) = self
            .commit_spool_to_r2(&entry, total_bytes, &content_type, &digest_hex, expires_at)
            .await
        {
            drop(_commit_pin);
            drop(writer_guard);
            entry.mark_failed(format!("R2 commit failed: {err}"));
            return Err(SpoolError::Store(err));
        }

        self.mark_entry_ready(&entry, total_bytes, &digest_hex);
        drop(_commit_pin);
        drop(writer_guard);

        Ok(UploadCompleteResponse {
            key: entry.key.clone(),
            upload_id,
            state: ArtifactPhase::Ready,
            size_bytes: total_bytes,
            sha256: digest_hex,
            expires_at: expires_at.to_rfc3339(),
        })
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
                    is_chunked: false,
                    reservations: HashMap::new(),
                }),
                chunked_writer: tokio::sync::Mutex::new(None),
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
