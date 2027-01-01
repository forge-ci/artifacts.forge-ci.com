use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chrono::{DateTime, Utc};
use futures::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{watch, RwLock, Semaphore};
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use uuid::Uuid;

use crate::janitor::JanitorState;
use crate::protocol::{
    clamp_ttl, validate_artifact_key, validate_artifact_prefix, validate_sha256_hex, ArtifactPhase,
    ByteRange, DeletePrefixResponse, DirectR2CompleteRequest, DirectR2InitRequest,
    DirectR2InitResponse, DirectR2PartUrl, UploadChunkResponse, UploadCompleteResponse,
    DEFAULT_TTL_SECS, MAX_TTL_SECS,
};
use crate::r2::{ObjectStore, StoreError, MULTIPART_PART_SIZE};
use crate::telemetry::{ServiceStats, DEFAULT_RSS_WARN_BYTES};

/// Size of disk read chunks streamed to HTTP downloaders (64 KiB).
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum consecutive zero-byte reads in `SpoolByteStream` when `offset < written_bytes`
/// before failing cleanly with `UnexpectedEof` (prevents infinite spin on truncated spool files).
const MAX_ZERO_READ_RETRIES: u32 = 32;
/// Backoff delay after initial fast yields when waiting on zero-byte spool reads.
const ZERO_READ_RETRY_DELAY: Duration = Duration::from_millis(5);

/// Chunk size used when reading newly contiguous spool bytes for gap-closing SHA-256 hashing.
const HASH_READ_CHUNK_SIZE: usize = 256 * 1024;

/// Coalesce incoming HTTP body frames up to 256 KiB per positional `pwrite` batch
/// (after the initial 512 KiB prefix, which flushes every frame immediately for minimal TTFB).
const PWRITE_COALESCE_BYTES: usize = 256 * 1024;
/// Upper bound on any single `pwrite` slice so large frames never allocate or hold multi-MiB buffers.
const MAX_PWRITE_SLICE_BYTES: usize = 512 * 1024;
const IMMEDIATE_FLUSH_PREFIX_BYTES: u64 = 512 * 1024;

/// Default global concurrency cap for in-flight R2 `UploadPart` / `put_file` 8 MiB buffers.
pub const DEFAULT_MAX_GLOBAL_R2_PARTS: usize = 4;

/// Default retention window for idle, unlinked terminal (`Ready`/`Failed`) entry metadata.
pub const DEFAULT_TERMINAL_METADATA_RETENTION_SECS: u64 = 300;

/// Default cap on idle, unlinked terminal (`Ready`/`Failed`) entries retained in memory.
pub const DEFAULT_MAX_TERMINAL_ENTRIES: usize = 256;

/// Maximum number of S3/R2 multipart upload parts permitted by the S3 protocol.
const MAX_S3_MULTIPART_PARTS: u64 = 10_000;

/// Disjoint, coalesced half-open byte intervals `[start, end)` received for a chunked upload.
#[derive(Debug, Default, Clone)]
pub struct IntervalSet {
    intervals: BTreeMap<u64, u64>,
}

impl IntervalSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the uncovered sub-ranges of `[start, end)` not yet present in this set.
    pub fn uncovered_subranges(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        if start >= end {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cursor = start;
        let scan_start = match self.intervals.range(..=start).next_back() {
            Some((&k, &v)) if v > start => k,
            _ => start,
        };
        for (&k, &v) in self.intervals.range(scan_start..) {
            if k >= end {
                break;
            }
            if k > cursor {
                out.push((cursor, k.min(end)));
            }
            if v > cursor {
                cursor = v;
            }
            if cursor >= end {
                break;
            }
        }
        if cursor < end {
            out.push((cursor, end));
        }
        out
    }

    /// Returns `true` if `[start, end)` is non-empty and already completely covered.
    pub fn contains_range(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        matches!(
            self.intervals.range(..=start).next_back(),
            Some((_, &iv_end)) if iv_end >= end
        )
    }

    /// Insert `[start, end)`, merging any overlapping or adjacent intervals.
    /// Returns the number of newly covered bytes.
    pub fn insert(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let scan_start = match self.intervals.range(..=start).next_back() {
            Some((&k, &v)) if v >= start => k,
            _ => start,
        };
        let mut m_start = start;
        let mut m_end = end;
        let mut covered_existing = 0u64;
        let mut to_remove = Vec::new();

        for (&k, &v) in self.intervals.range(scan_start..) {
            if k > m_end {
                break;
            }
            let ov_s = k.max(start);
            let ov_e = v.min(end);
            if ov_e > ov_s {
                covered_existing += ov_e - ov_s;
            }
            m_start = m_start.min(k);
            m_end = m_end.max(v);
            to_remove.push(k);
        }
        for k in to_remove {
            self.intervals.remove(&k);
        }
        self.intervals.insert(m_start, m_end);
        (end - start) - covered_existing
    }

    /// Length of the contiguous received prefix `[0, contiguous_bytes)`.
    pub fn contiguous_bytes(&self) -> u64 {
        self.intervals.get(&0).copied().unwrap_or(0)
    }

    /// Highest byte offset received so far (0 if empty).
    pub fn max_end(&self) -> u64 {
        self.intervals.values().next_back().copied().unwrap_or(0)
    }

    /// True if any gaps exist before `max_end()` (including a missing prefix starting at 0).
    pub fn has_gaps(&self) -> bool {
        self.contiguous_bytes() != self.max_end()
    }
}

#[cfg(unix)]
fn write_all_at_file(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.write_all_at(buf, offset)
}

#[cfg(not(unix))]
fn write_all_at_file(file: &std::fs::File, buf: &[u8], offset: u64) -> io::Result<()> {
    use std::io::{Seek, Write};
    let mut f = file.try_clone()?;
    f.seek(io::SeekFrom::Start(offset))?;
    f.write_all(buf)
}

#[cfg(unix)]
fn read_exact_at_file(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_at_file(file: &std::fs::File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::io::{Read, Seek};
    let mut f = file.try_clone()?;
    f.seek(io::SeekFrom::Start(offset))?;
    f.read_exact(buf)
}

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
    /// A relay upload with no new bytes for this long answers new readers with 410.
    pub abandoned_upload_after: Duration,
    pub lease_reservation_ttl: Duration,
    pub presign_ttl_secs: u64,
    pub r2_commit_retries: usize,
    pub r2_commit_retry_backoff: Duration,
    /// Part size for stream-through R2 multipart uploads and direct-to-R2 multipart (default 8 MiB).
    pub r2_part_size: u64,
    /// Maximum number of concurrent in-flight R2 `UploadPart` tasks per chunked upload (default 3).
    pub r2_max_concurrent_parts: usize,
    /// Global maximum concurrent in-flight R2 `UploadPart` / `put_file` buffers across all uploads (default 4).
    pub max_global_r2_parts: usize,
    /// Minimum artifact size to use direct-to-R2 presigned multipart upload (default 8 MiB).
    pub direct_r2_min_bytes: u64,
    /// Retention window for idle, unlinked terminal (`Ready`/`Failed`) entry metadata (default 5 min).
    pub terminal_metadata_retention: Duration,
    /// Maximum idle, unlinked terminal (`Ready`/`Failed`) entries retained in memory (default 256).
    pub max_terminal_entries: usize,
    /// Process RSS warning threshold in bytes for SLO alerts (default 384 MiB).
    pub rss_warn_bytes: u64,
    /// Lifetime of a direct-to-R2 presigned multipart session (default 1 h).
    ///
    /// Part bytes go straight from the client to R2, so the server sees no traffic between
    /// `init` and `complete`. `upload_stall_timeout` must therefore not apply to these
    /// sessions: it made the janitor abort live multipart uploads mid-flight (`NoSuchUpload`
    /// on part PUTs). Presigned part URLs are signed for at least this long, and the janitor
    /// reaps a direct-to-R2 session (aborting its multipart upload) only after this long.
    pub direct_r2_session_timeout: Duration,
}

/// Default lifetime of a direct-to-R2 presigned multipart session (1 h).
pub const DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS: u64 = 3600;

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
            abandoned_upload_after: Duration::from_secs(30),
            lease_reservation_ttl: Duration::from_secs(60),
            presign_ttl_secs: 900,
            r2_commit_retries: 3,
            r2_commit_retry_backoff: Duration::from_millis(500),
            r2_part_size: MULTIPART_PART_SIZE as u64,
            r2_max_concurrent_parts: 3,
            max_global_r2_parts: DEFAULT_MAX_GLOBAL_R2_PARTS,
            direct_r2_min_bytes: MULTIPART_PART_SIZE as u64,
            terminal_metadata_retention: Duration::from_secs(
                DEFAULT_TERMINAL_METADATA_RETENTION_SECS,
            ),
            max_terminal_entries: DEFAULT_MAX_TERMINAL_ENTRIES,
            rss_warn_bytes: DEFAULT_RSS_WARN_BYTES,
            direct_r2_session_timeout: Duration::from_secs(DEFAULT_DIRECT_R2_SESSION_TIMEOUT_SECS),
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
    /// Contiguous verified prefix `[0, written_bytes)` readable by live stream downloaders.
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
    /// Whether this upload session uploads directly to R2 via presigned multipart URLs.
    pub is_direct_r2: bool,
    /// Active R2 multipart upload ID if stream-through or direct-to-R2 multipart is in progress.
    pub r2_multipart_upload_id: Option<String>,
    /// Lease reservations acquired via `POST /lease` before `GET /stream` attaches.
    pub reservations: HashMap<String, Instant>,
    /// Token subject that opened the current direct-to-R2 session.
    pub uploader: Option<String>,
}

/// Stream-through R2 multipart upload tracker owned by an active `ChunkedWriter`.
pub struct StreamMultipartState {
    pub r2_upload_id: Option<String>,
    pub dispatched_bytes: u64,
    pub next_part_number: u32,
    pub semaphore: Arc<Semaphore>,
    pub global_semaphore: Arc<Semaphore>,
    pub in_flight: JoinSet<Result<(u32, String), StoreError>>,
    pub completed_parts: Vec<(u32, String)>,
    pub failed_error: Option<StoreError>,
}

impl StreamMultipartState {
    pub fn new(max_concurrent_parts: usize, global_semaphore: Arc<Semaphore>) -> Self {
        Self {
            r2_upload_id: None,
            dispatched_bytes: 0,
            next_part_number: 1,
            semaphore: Arc::new(Semaphore::new(max_concurrent_parts.max(1))),
            global_semaphore,
            in_flight: JoinSet::new(),
            completed_parts: Vec::new(),
            failed_error: None,
        }
    }

    /// Non-blocking harvest of any already-finished background `UploadPart` tasks.
    pub fn harvest_ready(&mut self) {
        while let Some(res) = self.in_flight.try_join_next() {
            match res {
                Ok(Ok(part)) => self.completed_parts.push(part),
                Ok(Err(err)) => {
                    if self.failed_error.is_none() {
                        self.failed_error = Some(err);
                    }
                }
                Err(join_err) => {
                    if self.failed_error.is_none() {
                        self.failed_error = Some(StoreError::Http(format!(
                            "R2 upload_part task failed: {join_err}"
                        )));
                    }
                }
            }
        }
    }
}

/// Active positional file handle, received interval tracker, rolling SHA-256 hasher,
/// and stream-through R2 multipart state for multi-request chunked uploads
/// (`POST /v1/upload-chunk/{key}` + `POST /v1/upload-complete/{key}`).
pub struct ChunkedWriter {
    pub upload_id: String,
    pub file: Arc<std::fs::File>,
    pub intervals: IntervalSet,
    pub hashed_bytes: u64,
    pub hasher: Sha256,
    pub mp: StreamMultipartState,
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
    /// Exact spool bytes added to `metrics.spool_bytes_live` for this entry so `maybe_unlink_spool`
    /// subtracts the exact tracked total without logical-vs-physical drift on sparse spools.
    pub spool_bytes_tracked: AtomicU64,
    pub store: Arc<dyn ObjectStore>,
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

    /// Record `n` newly written spool bytes for this entry and increment global `spool_bytes_live`.
    /// Call while holding `self.state` (with `phase != Failed`) so `maybe_unlink_spool` cannot race.
    pub fn record_spool_bytes(&self, n: u64) {
        if n > 0 {
            self.spool_bytes_tracked.fetch_add(n, Ordering::Relaxed);
            self.metrics.add_spool_bytes(n);
        }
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
            let tracked_bytes = self.spool_bytes_tracked.swap(0, Ordering::AcqRel);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = tokio::fs::remove_file(&path).await;
                    metrics.sub_spool_bytes(tracked_bytes);
                    metrics.spools_unlinked.fetch_add(1, Ordering::Relaxed);
                });
            } else {
                let _ = std::fs::remove_file(&path);
                metrics.sub_spool_bytes(tracked_bytes);
                metrics.spools_unlinked.fetch_add(1, Ordering::Relaxed);
            }
            return true;
        }
        false
    }

    /// Internal helper: transition entry to `Failed`, wake readers, and return any in-progress
    /// R2 multipart `upload_id` that must be aborted.
    fn transition_failed(&self, reason: String) -> (bool, Option<String>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let r2_mp = st.r2_multipart_upload_id.take();
        if matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed) {
            return (false, r2_mp);
        }
        st.phase = ArtifactPhase::Failed;
        st.error = Some(reason.clone());
        st.last_activity = Instant::now();
        let prog = UploadProgress {
            phase: ArtifactPhase::Failed,
            written_bytes: st.written_bytes,
            expected_size: st.expected_size,
            final_size: None,
            sha256: None,
            error: Some(reason),
        };
        let _ = self.progress_tx.send_replace(prog);
        (true, r2_mp)
    }

    /// Mark the entry as `Failed` (if not already `Ready` or `Failed`), waking all stalled readers,
    /// and asynchronously aborting any in-progress R2 multipart upload.
    pub fn mark_failed(&self, reason: impl Into<String>) {
        let (changed, r2_mp) = self.transition_failed(reason.into());
        if changed {
            if let Ok(mut w) = self.chunked_writer.try_lock() {
                *w = None;
            }
            self.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.stats.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.maybe_unlink_spool();
        }
        if let Some(r2_uid) = r2_mp {
            let store = self.store.clone();
            let key = self.key.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(e) = store.abort_multipart_upload(&key, &r2_uid).await {
                        warn!(key = %key, upload_id = %r2_uid, error = %e, "failed to abort R2 multipart upload on failure");
                    }
                });
            }
        }
    }

    /// Async counterpart to `mark_failed` that drops any active `ChunkedWriter` (canceling in-flight
    /// R2 part uploads) and deterministically awaits `abort_multipart_upload` before returning.
    /// Caller MUST NOT hold `self.chunked_writer` when calling this method.
    pub async fn mark_failed_and_abort(&self, reason: impl Into<String>) {
        let (changed, r2_mp) = self.transition_failed(reason.into());
        {
            let mut w = self.chunked_writer.lock().await;
            *w = None;
        }
        if changed {
            self.metrics.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.stats.uploads_failed.fetch_add(1, Ordering::Relaxed);
            self.maybe_unlink_spool();
        }
        if let Some(r2_uid) = r2_mp {
            if let Err(e) = self.store.abort_multipart_upload(&self.key, &r2_uid).await {
                warn!(key = %self.key, upload_id = %r2_uid, error = %e, "failed to abort R2 multipart upload");
            }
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
    pub direct_r2_uploads_completed: AtomicU64,
    pub direct_r2_bytes_uploaded: AtomicU64,
    pub direct_r2_fallbacks_to_relay: AtomicU64,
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
            direct_r2_uploads_completed: self.direct_r2_uploads_completed.load(Ordering::Relaxed),
            direct_r2_bytes_uploaded: self.direct_r2_bytes_uploaded.load(Ordering::Relaxed),
            direct_r2_fallbacks_to_relay: self.direct_r2_fallbacks_to_relay.load(Ordering::Relaxed),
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
    #[serde(default)]
    pub direct_r2_uploads_completed: u64,
    #[serde(default)]
    pub direct_r2_bytes_uploaded: u64,
    #[serde(default)]
    pub direct_r2_fallbacks_to_relay: u64,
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
    /// Redirect grants and metadata the R2 janitor keeps between passes.
    pub janitor_state: JanitorState,
    /// Global semaphore bounding total concurrent in-flight R2 `UploadPart` / `put_file` buffers
    /// across all concurrent upload sessions so peak server RAM stays strictly bounded.
    pub global_r2_part_semaphore: Arc<Semaphore>,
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
        let max_global_parts = config.max_global_r2_parts.max(1);
        Ok(Self {
            config,
            entries: RwLock::new(HashMap::new()),
            store,
            metrics: Arc::new(ArtifactMetrics::new_default()),
            stats: Arc::new(ServiceStats::new()),
            janitor_state: JanitorState::default(),
            global_r2_part_semaphore: Arc::new(Semaphore::new(max_global_parts)),
        })
    }

    pub fn metrics_snapshot(&self) -> ArtifactMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Prune idle, unlinked terminal (`Ready`/`Failed`) metadata entries that either exceed
    /// `terminal_metadata_retention` / `expires_at` or push total terminal entries above
    /// `max_terminal_entries`. Active/in-flight entries and entries with live leases or spools
    /// are never touched.
    pub fn prune_terminal_entries_locked(
        &self,
        map: &mut HashMap<String, Arc<ArtifactEntry>>,
        dry_run: bool,
    ) -> usize {
        let now_mono = Instant::now();
        let now_utc = Utc::now();
        let retention = self.config.terminal_metadata_retention;
        let max_terminal = self.config.max_terminal_entries;

        let mut expired_keys = Vec::new();
        let mut live_terminal: Vec<(String, Instant)> = Vec::new();

        for (key, entry) in map.iter() {
            if entry.active_stream_leases.load(Ordering::Acquire) > 0 {
                continue;
            }
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.reservations.retain(|_, dl| *dl > now_mono);
            let is_terminal = matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed);
            if !is_terminal || !st.reservations.is_empty() || st.spool_present {
                continue;
            }
            let idle = now_mono.saturating_duration_since(st.last_activity);
            if idle >= retention || st.expires_at <= now_utc {
                expired_keys.push(key.clone());
            } else {
                live_terminal.push((key.clone(), st.last_activity));
            }
        }

        let mut to_remove = expired_keys;
        if live_terminal.len() > max_terminal {
            live_terminal.sort_by_key(|(_, ts)| *ts);
            let excess = live_terminal.len() - max_terminal;
            to_remove.extend(live_terminal.into_iter().take(excess).map(|(k, _)| k));
        }

        if dry_run {
            return to_remove.len();
        }

        let mut pruned = 0usize;
        for key in to_remove {
            if let Some(ent) = map.get(&key) {
                if ent.active_stream_leases.load(Ordering::Acquire) == 0 {
                    map.remove(&key);
                    pruned += 1;
                }
            }
        }
        if pruned > 0 && map.capacity() > 512 && map.len().saturating_mul(4) < map.capacity() {
            map.shrink_to_fit();
        }
        pruned
    }

    /// Acquire the registry write lock and prune idle terminal entries.
    pub async fn prune_terminal_entries(&self) -> usize {
        let mut map = self.entries.write().await;
        self.prune_terminal_entries_locked(&mut map, false)
    }

    fn maybe_prune_terminal_entries_locked(&self, map: &mut HashMap<String, Arc<ArtifactEntry>>) {
        if map.len() > self.config.max_terminal_entries {
            self.prune_terminal_entries_locked(map, false);
        }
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
                is_direct_r2: false,
                r2_multipart_upload_id: None,
                reservations: HashMap::new(),
                uploader: None,
            }),
            chunked_writer: tokio::sync::Mutex::new(None),
            progress_tx,
            active_stream_leases: AtomicUsize::new(0),
            spool_unlinked: AtomicBool::new(false),
            spool_bytes_tracked: AtomicU64::new(0),
            store: self.store.clone(),
            metrics: self.metrics.clone(),
            stats: self.stats.clone(),
        });
        map.insert(key, entry.clone());
        self.maybe_prune_terminal_entries_locked(&mut map);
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
                        if let Some(req_ttl) = ttl_secs {
                            let ttl = clamp_ttl(
                                Some(req_ttl),
                                self.config.default_ttl_secs,
                                self.config.max_ttl_secs,
                            );
                            st.expires_at = Utc::now() + chrono::Duration::seconds(ttl as i64);
                        }
                        st.phase = ArtifactPhase::Uploading;
                        st.spool_present = true;
                        st.is_chunked = false;
                        st.is_direct_r2 = false;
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
                        self.maybe_prune_terminal_entries_locked(&mut map);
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
                self.maybe_prune_terminal_entries_locked(&mut map);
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
                is_direct_r2: false,
                r2_multipart_upload_id: None,
                reservations: HashMap::new(),
                uploader: None,
            }),
            chunked_writer: tokio::sync::Mutex::new(None),
            progress_tx,
            active_stream_leases: AtomicUsize::new(0),
            spool_unlinked: AtomicBool::new(false),
            spool_bytes_tracked: AtomicU64::new(0),
            store: self.store.clone(),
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

        let new_written = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            entry.record_spool_bytes(chunk.len() as u64);
            self.stats
                .bytes_uploaded_total
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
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
            let _global_permit = self
                .global_r2_part_semaphore
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| StoreError::Http("global R2 part semaphore closed".into()))?;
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

    async fn create_multipart_with_retry(
        &self,
        key: &str,
        content_type: &str,
        sha256: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, StoreError> {
        let mut last_err = None;
        for attempt in 0..=self.config.r2_commit_retries {
            if attempt > 0 {
                let shift = (attempt - 1).min(4) as u32;
                tokio::time::sleep(self.config.r2_commit_retry_backoff * (1u32 << shift)).await;
            }
            match self
                .store
                .create_multipart_upload(key, content_type, sha256, expires_at)
                .await
            {
                Ok(uid) => return Ok(uid),
                Err(e) => {
                    self.stats.r2_commit_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(key, attempt, error = %e, "R2 create_multipart_upload attempt failed");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.expect("at least one attempt"))
    }

    async fn complete_multipart_with_retry(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[(u32, String)],
    ) -> Result<(), StoreError> {
        let mut last_err = None;
        for attempt in 0..=self.config.r2_commit_retries {
            if attempt > 0 {
                let shift = (attempt - 1).min(4) as u32;
                tokio::time::sleep(self.config.r2_commit_retry_backoff * (1u32 << shift)).await;
            }
            match self
                .store
                .complete_multipart_upload(key, upload_id, parts.to_vec())
                .await
            {
                Ok(()) => return Ok(()),
                Err(e) => {
                    self.stats.r2_commit_errors.fetch_add(1, Ordering::Relaxed);
                    warn!(key, upload_id, attempt, error = %e, "R2 complete_multipart_upload attempt failed");
                    last_err = Some(e);
                }
            }
        }
        Err(last_err.expect("at least one attempt"))
    }

    /// Lazily start R2 multipart upload once `contiguous_bytes >= r2_part_size` and spawn
    /// bounded concurrent `UploadPart` tasks for every newly available full `r2_part_size` slice.
    async fn maybe_dispatch_r2_parts(
        &self,
        entry: &Arc<ArtifactEntry>,
        writer: &mut ChunkedWriter,
        contiguous_bytes: u64,
    ) {
        writer.mp.harvest_ready();
        let part_size = self.config.r2_part_size.max(1);
        if writer.mp.failed_error.is_some() {
            return;
        }
        if contiguous_bytes.saturating_sub(writer.mp.dispatched_bytes) < part_size {
            return;
        }

        if writer.mp.r2_upload_id.is_none() {
            let (content_type, expected_sha, expires_at) = {
                let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.phase == ArtifactPhase::Failed {
                    return;
                }
                (
                    st.content_type.clone(),
                    st.expected_sha256.clone(),
                    st.expires_at,
                )
            };
            match self
                .create_multipart_with_retry(
                    &entry.key,
                    &content_type,
                    expected_sha.as_deref(),
                    Some(expires_at),
                )
                .await
            {
                Ok(r2_uid) => {
                    let failed_while_creating = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.phase == ArtifactPhase::Failed {
                            true
                        } else {
                            st.r2_multipart_upload_id = Some(r2_uid.clone());
                            false
                        }
                    };
                    if failed_while_creating {
                        let _ = self.store.abort_multipart_upload(&entry.key, &r2_uid).await;
                        return;
                    }
                    writer.mp.r2_upload_id = Some(r2_uid);
                }
                Err(err) => {
                    writer.mp.failed_error = Some(err);
                    return;
                }
            }
        }

        let Some(r2_uid) = writer.mp.r2_upload_id.clone() else {
            return;
        };

        while contiguous_bytes.saturating_sub(writer.mp.dispatched_bytes) >= part_size {
            let part_offset = writer.mp.dispatched_bytes;
            let part_len = part_size;
            let part_number = writer.mp.next_part_number;
            writer.mp.dispatched_bytes += part_len;
            writer.mp.next_part_number += 1;

            let sem = writer.mp.semaphore.clone();
            let global_sem = writer.mp.global_semaphore.clone();
            let file = writer.file.clone();
            let store = self.store.clone();
            let stats = self.stats.clone();
            let key = entry.key.clone();
            let upload_id = r2_uid.clone();
            let retries = self.config.r2_commit_retries;
            let backoff = self.config.r2_commit_retry_backoff;

            writer.mp.in_flight.spawn(async move {
                let _entry_permit = sem
                    .acquire_owned()
                    .await
                    .map_err(|_| StoreError::Http("multipart semaphore closed".into()))?;
                let _global_permit = global_sem
                    .acquire_owned()
                    .await
                    .map_err(|_| StoreError::Http("global R2 part semaphore closed".into()))?;
                let data = tokio::task::spawn_blocking(move || -> io::Result<Bytes> {
                    let mut buf = vec![0u8; part_len as usize];
                    read_exact_at_file(&file, &mut buf, part_offset)?;
                    Ok(Bytes::from(buf))
                })
                .await
                .map_err(|e| StoreError::Http(format!("spool part read task panicked: {e}")))?
                .map_err(StoreError::Io)?;

                let etag = upload_part_with_retry(
                    &store,
                    &stats,
                    &key,
                    &upload_id,
                    part_number,
                    data,
                    retries,
                    backoff,
                )
                .await?;
                Ok((part_number, etag))
            });
        }
    }

    fn mark_entry_ready(&self, entry: &Arc<ArtifactEntry>, total_bytes: u64, digest_hex: &str) {
        self.janitor_state.record_commit(&entry.key);
        {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.phase = ArtifactPhase::Ready;
            st.r2_committed = true;
            st.r2_multipart_upload_id = None;
            st.written_bytes = total_bytes;
            st.final_size = Some(total_bytes);
            st.sha256 = Some(digest_hex.to_string());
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

    /// Stream an HTTP chunk body into a multi-request streaming upload (`POST /v1/upload-chunk/{key}`)
    /// with lock-free concurrent positional `pwrite` (`FileExt::write_all_at`), interval merging,
    /// contiguous-prefix watermark (`written_bytes = contiguous_bytes`), gap-closing rolling SHA-256,
    /// and stream-through R2 multipart part dispatch.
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
        if params.offset > self.config.max_artifact_bytes {
            return Err(SpoolError::PayloadTooLarge {
                max_bytes: self.config.max_artifact_bytes,
            });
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
                        if params.expected_size.is_some() {
                            st.expected_size = params.expected_size;
                        }
                        if norm_sha.is_some() {
                            st.expected_sha256 = norm_sha;
                        }
                        if let Some(ct) = params.content_type {
                            st.content_type = ct;
                        }
                        if let Some(req_ttl) = params.ttl_secs {
                            let ttl = clamp_ttl(
                                Some(req_ttl),
                                self.config.default_ttl_secs,
                                self.config.max_ttl_secs,
                            );
                            st.expires_at = Utc::now() + chrono::Duration::seconds(ttl as i64);
                        }
                        st.phase = ArtifactPhase::Uploading;
                        st.is_chunked = true;
                        st.is_direct_r2 = false;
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
                        if !st.is_chunked || st.is_direct_r2 {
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
                            self.maybe_prune_terminal_entries_locked(&mut map);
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
                self.maybe_prune_terminal_entries_locked(&mut map);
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

        // 2. Lazily initialize the spool file & `ChunkedWriter` once under a brief lock, then
        //    release the lock so concurrent chunks execute `pwrite` in parallel!
        let (file, upload_id) = {
            let mut writer_guard = entry.chunked_writer.lock().await;
            let (phase, uid, written_bytes, err_msg, is_chunked) = {
                let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                (
                    st.phase,
                    st.upload_id.clone(),
                    st.written_bytes,
                    st.error.clone(),
                    st.is_chunked && !st.is_direct_r2,
                )
            };
            match phase {
                ArtifactPhase::Failed => {
                    *writer_guard = None;
                    return Err(SpoolError::UploadFailed(
                        err_msg.unwrap_or_else(|| "upload failed".into()),
                    ));
                }
                ArtifactPhase::Committing | ArtifactPhase::Ready => {
                    drop(writer_guard);
                    let drained = self.drain_chunk_len(&mut stream, frame_timeout).await?;
                    if params.offset.saturating_add(drained) <= written_bytes {
                        return Ok(UploadChunkResponse {
                            key,
                            upload_id: uid,
                            written_bytes,
                            deduplicated: true,
                        });
                    }
                    return Err(SpoolError::Conflict(key));
                }
                ArtifactPhase::Pending | ArtifactPhase::Uploading => {
                    if !is_chunked {
                        return Err(SpoolError::Conflict(format!(
                            "active upload for {key} is not a chunked session"
                        )));
                    }
                }
            }

            if writer_guard.is_none() {
                let spool_path = entry.spool_path.clone();
                let std_file = match tokio::task::spawn_blocking(move || {
                    std::fs::OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .read(true)
                        .write(true)
                        .open(&spool_path)
                })
                .await
                {
                    Ok(Ok(f)) => Arc::new(f),
                    Ok(Err(e)) => {
                        drop(writer_guard);
                        entry
                            .mark_failed_and_abort(format!("failed to create spool file: {e}"))
                            .await;
                        return Err(SpoolError::Io(e));
                    }
                    Err(e) => {
                        drop(writer_guard);
                        entry
                            .mark_failed_and_abort(format!("spool open task failed: {e}"))
                            .await;
                        return Err(SpoolError::Io(io::Error::other(e.to_string())));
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
                    upload_id: uid.clone(),
                    file: std_file,
                    intervals: IntervalSet::new(),
                    hashed_bytes: 0,
                    hasher: Sha256::new(),
                    mp: StreamMultipartState::new(
                        self.config.r2_max_concurrent_parts,
                        self.global_r2_part_semaphore.clone(),
                    ),
                });
                self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
                self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
            }

            let f = writer_guard
                .as_ref()
                .expect("chunked writer initialized")
                .file
                .clone();
            (f, uid)
        };

        // 3. Stream frames concurrently with lock-free positional `pwrite`, coalescing tiny TCP
        //    frames up to 256 KiB (while flushing immediately within the first 512 KiB for minimal
        //    cut-through time-to-first-byte) before advancing `contiguous_bytes`, SHA-256, and R2 parts.
        let mut batch_offset = params.offset;
        let mut pending = BytesMut::new();
        let mut chunk_total_bytes = 0u64;
        let mut newly_covered_total = 0u64;

        loop {
            let next_frame = tokio::time::timeout(frame_timeout, stream.next()).await;
            match next_frame {
                Ok(Some(Ok(frame))) => {
                    if frame.is_empty() {
                        continue;
                    }
                    let frame_len = frame.len() as u64;
                    let Some(next_end) = batch_offset
                        .checked_add(pending.len() as u64)
                        .and_then(|v| v.checked_add(frame_len))
                    else {
                        entry
                            .mark_failed_and_abort("artifact exceeded max_artifact_bytes")
                            .await;
                        return Err(SpoolError::PayloadTooLarge {
                            max_bytes: self.config.max_artifact_bytes,
                        });
                    };
                    if next_end > self.config.max_artifact_bytes {
                        entry
                            .mark_failed_and_abort("artifact exceeded max_artifact_bytes")
                            .await;
                        return Err(SpoolError::PayloadTooLarge {
                            max_bytes: self.config.max_artifact_bytes,
                        });
                    }
                    chunk_total_bytes += frame_len;

                    // Flush `pending` first if combining with `frame` would exceed bounded slice size.
                    if !pending.is_empty()
                        && pending.len().saturating_add(frame.len()) > MAX_PWRITE_SLICE_BYTES
                    {
                        let batch = pending.split().freeze();
                        let batch_len = batch.len() as u64;
                        newly_covered_total += self
                            .commit_pwrite_slice(&entry, &file, &key, batch_offset, batch)
                            .await?;
                        batch_offset += batch_len;
                        if pending.capacity() > MAX_PWRITE_SLICE_BYTES {
                            pending = BytesMut::new();
                        }
                    }

                    // Fast zero-copy path when flushing bounded slices directly without coalescing.
                    if pending.is_empty()
                        && (batch_offset < IMMEDIATE_FLUSH_PREFIX_BYTES
                            || frame.len() >= PWRITE_COALESCE_BYTES)
                    {
                        if frame.len() <= MAX_PWRITE_SLICE_BYTES {
                            newly_covered_total += self
                                .commit_pwrite_slice(&entry, &file, &key, batch_offset, frame)
                                .await?;
                            batch_offset += frame_len;
                        } else {
                            let mut pos = 0usize;
                            while pos < frame.len() {
                                let end = (pos + MAX_PWRITE_SLICE_BYTES).min(frame.len());
                                let sub = frame.slice(pos..end);
                                let sub_len = sub.len() as u64;
                                newly_covered_total += self
                                    .commit_pwrite_slice(&entry, &file, &key, batch_offset, sub)
                                    .await?;
                                batch_offset += sub_len;
                                pos = end;
                            }
                        }
                    } else {
                        pending.extend_from_slice(&frame);
                        if batch_offset < IMMEDIATE_FLUSH_PREFIX_BYTES
                            || pending.len() >= PWRITE_COALESCE_BYTES
                        {
                            let batch = pending.split().freeze();
                            let batch_len = batch.len() as u64;
                            newly_covered_total += self
                                .commit_pwrite_slice(&entry, &file, &key, batch_offset, batch)
                                .await?;
                            batch_offset += batch_len;
                            if pending.capacity() > MAX_PWRITE_SLICE_BYTES {
                                pending = BytesMut::new();
                            }
                        }
                    }
                }
                Ok(Some(Err(err))) => {
                    warn!(key = %entry.key, offset = batch_offset, error = %err, "chunk HTTP body stream interrupted");
                    return Err(SpoolError::StreamInterrupted(err.to_string()));
                }
                Ok(None) => {
                    if !pending.is_empty() {
                        let batch = pending.split().freeze();
                        newly_covered_total += self
                            .commit_pwrite_slice(&entry, &file, &key, batch_offset, batch)
                            .await?;
                    }
                    let final_contiguous = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        if st.phase == ArtifactPhase::Failed {
                            return Err(SpoolError::UploadFailed(
                                st.error.clone().unwrap_or_else(|| "upload failed".into()),
                            ));
                        }
                        st.last_activity = Instant::now();
                        if st.phase == ArtifactPhase::Uploading {
                            let prog = UploadProgress {
                                phase: ArtifactPhase::Uploading,
                                written_bytes: st.written_bytes,
                                expected_size: st.expected_size,
                                final_size: None,
                                sha256: st.expected_sha256.clone(),
                                error: None,
                            };
                            let _ = entry.progress_tx.send_replace(prog);
                        }
                        st.written_bytes
                    };
                    let deduplicated = if chunk_total_bytes > 0 {
                        newly_covered_total == 0
                    } else {
                        params.offset < final_contiguous
                    };
                    return Ok(UploadChunkResponse {
                        key,
                        upload_id,
                        written_bytes: final_contiguous,
                        deduplicated,
                    });
                }
                Err(_) => {
                    warn!(key = %entry.key, offset = batch_offset, "timed out waiting for next frame of upload chunk");
                    return Err(SpoolError::UploadStalled);
                }
            }
        }
    }

    async fn commit_pwrite_slice(
        &self,
        entry: &Arc<ArtifactEntry>,
        file: &Arc<std::fs::File>,
        key: &str,
        frame_offset: u64,
        frame: Bytes,
    ) -> Result<u64, SpoolError> {
        let frame_end = frame_offset + frame.len() as u64;

        // Determine which sub-ranges of `[frame_offset, frame_end)` are not yet on disk
        // so we NEVER overwrite already-received/already-hashed bytes and skip disk I/O
        // entirely for duplicate retries.
        let uncovered = {
            let writer_guard = entry.chunked_writer.lock().await;
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            if matches!(st.phase, ArtifactPhase::Committing | ArtifactPhase::Ready) {
                if frame_end <= st.written_bytes {
                    Vec::new()
                } else {
                    return Err(SpoolError::Conflict(key.to_string()));
                }
            } else {
                match writer_guard.as_ref() {
                    Some(w) => w.intervals.uncovered_subranges(frame_offset, frame_end),
                    None => {
                        return Err(SpoolError::Conflict(format!(
                            "chunked writer closed for {key}"
                        )));
                    }
                }
            }
        };

        if uncovered.is_empty() {
            return Ok(0);
        }

        // Lock-free positional `pwrite` in blocking pool for each uncovered sub-slice.
        for &(sub_start, sub_end) in &uncovered {
            let rel_s = (sub_start - frame_offset) as usize;
            let rel_e = (sub_end - frame_offset) as usize;
            let sub_bytes = frame.slice(rel_s..rel_e);
            let f = file.clone();
            match tokio::task::spawn_blocking(move || write_all_at_file(&f, &sub_bytes, sub_start))
                .await
            {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    entry
                        .mark_failed_and_abort(format!("spool pwrite error: {e}"))
                        .await;
                    return Err(SpoolError::Io(e));
                }
                Err(e) => {
                    entry
                        .mark_failed_and_abort(format!("spool pwrite task failed: {e}"))
                        .await;
                    return Err(SpoolError::Io(io::Error::other(e.to_string())));
                }
            }
        }

        // Brief critical section: merge intervals, advance rolling SHA-256 up to
        // `contiguous_bytes`, wake readers, and dispatch ready R2 multipart parts.
        let mut writer_guard = entry.chunked_writer.lock().await;
        {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                *writer_guard = None;
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
        }
        let Some(writer) = writer_guard.as_mut() else {
            return Err(SpoolError::Conflict(format!(
                "chunked writer closed for {key}"
            )));
        };

        let mut frame_newly_covered = 0u64;
        for &(sub_start, sub_end) in &uncovered {
            frame_newly_covered += writer.intervals.insert(sub_start, sub_end);
        }

        let new_contiguous = writer.intervals.contiguous_bytes();
        if writer.hashed_bytes < new_contiguous {
            // Fast path: hash in-memory bytes directly when this frame covers `hashed_bytes`
            // (zero extra disk read on the common in-order path!).
            if frame_offset <= writer.hashed_bytes && frame_end > writer.hashed_bytes {
                let skip = (writer.hashed_bytes - frame_offset) as usize;
                let take_end = frame_end.min(new_contiguous);
                let take = (take_end - writer.hashed_bytes) as usize;
                writer.hasher.update(&frame[skip..skip + take]);
                writer.hashed_bytes = take_end;
            }

            // Gap-closing path: read any additional newly-contiguous bytes from disk
            // (already written earlier out-of-order) sequentially into the hasher.
            if writer.hashed_bytes < new_contiguous {
                let start = writer.hashed_bytes;
                let end = new_contiguous;
                let f = writer.file.clone();
                let mut hasher = std::mem::replace(&mut writer.hasher, Sha256::new());
                let hash_res = tokio::task::spawn_blocking(move || -> io::Result<Sha256> {
                    let mut pos = start;
                    let mut buf = vec![0u8; HASH_READ_CHUNK_SIZE];
                    while pos < end {
                        let to_read = ((end - pos) as usize).min(buf.len());
                        read_exact_at_file(&f, &mut buf[..to_read], pos)?;
                        hasher.update(&buf[..to_read]);
                        pos += to_read as u64;
                    }
                    Ok(hasher)
                })
                .await;
                match hash_res {
                    Ok(Ok(updated)) => {
                        writer.hasher = updated;
                        writer.hashed_bytes = end;
                    }
                    Ok(Err(e)) => {
                        drop(writer_guard);
                        entry
                            .mark_failed_and_abort(format!("spool hash read error: {e}"))
                            .await;
                        return Err(SpoolError::Io(e));
                    }
                    Err(e) => {
                        drop(writer_guard);
                        entry
                            .mark_failed_and_abort(format!("spool hash task failed: {e}"))
                            .await;
                        return Err(SpoolError::Io(io::Error::other(e.to_string())));
                    }
                }
            }
        }

        // Publish `contiguous_bytes` watermark to live `SpoolByteStream` readers.
        {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.phase == ArtifactPhase::Failed {
                *writer_guard = None;
                return Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                ));
            }
            if frame_newly_covered > 0 {
                entry.record_spool_bytes(frame_newly_covered);
                self.stats
                    .bytes_uploaded_total
                    .fetch_add(frame_newly_covered, Ordering::Relaxed);
            }
            st.written_bytes = new_contiguous;
            st.last_activity = Instant::now();
            let prog = UploadProgress {
                phase: ArtifactPhase::Uploading,
                written_bytes: new_contiguous,
                expected_size: st.expected_size,
                final_size: None,
                sha256: st.expected_sha256.clone(),
                error: None,
            };
            let _ = entry.progress_tx.send_replace(prog);
        }

        // Stream-through R2 multipart dispatch (Issue #1).
        self.maybe_dispatch_r2_parts(entry, writer, new_contiguous)
            .await;

        Ok(frame_newly_covered)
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
    /// - Idempotent if already `Ready`.
    /// - Verifies there are NO remaining gaps in received intervals (`409 Conflict` with
    ///   `expected_offset = contiguous_bytes` while keeping the session alive!).
    /// - Verifies size & SHA-256 (`400` / `422` + aborts any in-progress R2 multipart upload!).
    /// - Finishes stream-through R2 multipart (waits for in-flight parts, uploads trailing tail part,
    ///   calls `complete_multipart_upload`), or falls back to single `put_file` if `< r2_part_size`.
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
                    if st.is_direct_r2 {
                        return Err(SpoolError::Conflict(format!(
                            "{key} is a direct-to-R2 upload; call /v1/direct-r2/complete"
                        )));
                    }
                    Action::FinalizeUploading
                }
            }
        };

        let writer_opt = match action {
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
                drop(file);
                {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.spool_present = true;
                }
                self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
                self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
                None
            }
            Action::FinalizeUploading => {
                let Some(writer) = writer_guard.as_ref() else {
                    return Err(SpoolError::Conflict(format!(
                        "no active chunked writer for {key}"
                    )));
                };
                // Verify NO remaining gaps! Leave `writer` intact so uploader can close the gap
                // at `expected_offset` and retry `/v1/upload-complete`.
                if writer.intervals.has_gaps() {
                    return Err(SpoolError::OffsetMismatch {
                        expected_offset: writer.intervals.contiguous_bytes(),
                        got_offset: writer.intervals.max_end(),
                    });
                }
                Some(writer_guard.take().expect("checked present"))
            }
        };

        let (total_bytes, digest_hex, file_opt, mp_opt) = match writer_opt {
            Some(writer) => {
                let contiguous = writer.intervals.contiguous_bytes();
                let digest = hex::encode(writer.hasher.finalize());
                (contiguous, digest, Some(writer.file), Some(writer.mp))
            }
            None => (0u64, hex::encode(Sha256::new().finalize()), None, None),
        };

        enum VerifyOutcome {
            Ok {
                upload_id: String,
                content_type: String,
                expires_at: DateTime<Utc>,
            },
            Failed(String),
            SizeMismatch {
                expected: u64,
                actual: u64,
            },
            DigestMismatch {
                expected: String,
                actual: String,
            },
        }

        let verify = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let size_mismatch = [st.expected_size, expected_size]
                .into_iter()
                .flatten()
                .find(|&sz| total_bytes != sz);
            let sha_mismatch = [st.expected_sha256.as_ref(), norm_sha.as_ref()]
                .into_iter()
                .flatten()
                .find(|exp_sha| *exp_sha != &digest_hex)
                .cloned();
            if st.phase == ArtifactPhase::Failed {
                VerifyOutcome::Failed(st.error.clone().unwrap_or_else(|| "upload failed".into()))
            } else if let Some(exp_sz) = size_mismatch {
                VerifyOutcome::SizeMismatch {
                    expected: exp_sz,
                    actual: total_bytes,
                }
            } else if let Some(expected) = sha_mismatch {
                VerifyOutcome::DigestMismatch {
                    expected,
                    actual: digest_hex.clone(),
                }
            } else {
                st.phase = ArtifactPhase::Committing;
                st.written_bytes = total_bytes;
                st.final_size = Some(total_bytes);
                st.sha256 = Some(digest_hex.clone());
                st.last_activity = Instant::now();
                let prog = UploadProgress {
                    phase: ArtifactPhase::Committing,
                    written_bytes: total_bytes,
                    expected_size: Some(total_bytes),
                    final_size: Some(total_bytes),
                    sha256: Some(digest_hex.clone()),
                    error: None,
                };
                let _ = entry.progress_tx.send_replace(prog);
                VerifyOutcome::Ok {
                    upload_id: st.upload_id.clone(),
                    content_type: st.content_type.clone(),
                    expires_at: st.expires_at,
                }
            }
        };

        // Release `writer_guard` now (either failing or phase is `Committing`).
        drop(writer_guard);

        let (upload_id, content_type, expires_at) = match verify {
            VerifyOutcome::Ok {
                upload_id,
                content_type,
                expires_at,
            } => (upload_id, content_type, expires_at),
            VerifyOutcome::Failed(msg) => return Err(SpoolError::UploadFailed(msg)),
            VerifyOutcome::SizeMismatch { expected, actual } => {
                drop(mp_opt);
                drop(file_opt);
                entry
                    .mark_failed_and_abort(format!(
                        "size mismatch: expected {expected} bytes, got {actual}"
                    ))
                    .await;
                return Err(SpoolError::SizeMismatch { expected, actual });
            }
            VerifyOutcome::DigestMismatch { expected, actual } => {
                drop(mp_opt);
                drop(file_opt);
                entry
                    .mark_failed_and_abort(format!(
                        "digest mismatch: expected {expected}, got {actual}"
                    ))
                    .await;
                return Err(SpoolError::DigestMismatch { expected, actual });
            }
        };

        let _commit_pin = self.pin_entry(&entry);

        let commit_result: Result<(), StoreError> = async {
            if let Some(mut mp) = mp_opt {
                if let Some(r2_upload_id) = mp.r2_upload_id.clone() {
                    // Wait for all in-flight stream-through R2 part uploads to finish.
                    while let Some(res) = mp.in_flight.join_next().await {
                        match res {
                            Ok(Ok(part)) => mp.completed_parts.push(part),
                            Ok(Err(err)) => {
                                if mp.failed_error.is_none() {
                                    mp.failed_error = Some(err);
                                }
                            }
                            Err(join_err) => {
                                if mp.failed_error.is_none() {
                                    mp.failed_error = Some(StoreError::Http(format!(
                                        "R2 upload_part task failed: {join_err}"
                                    )));
                                }
                            }
                        }
                    }

                    if let Some(err) = mp.failed_error.take() {
                        return Err(err);
                    }

                    // Upload any trailing `< r2_part_size` tail slice as the final multipart part.
                    let remaining = total_bytes.saturating_sub(mp.dispatched_bytes);
                    if remaining > 0 {
                        let _global_permit = self
                            .global_r2_part_semaphore
                            .clone()
                            .acquire_owned()
                            .await
                            .map_err(|_| {
                                StoreError::Http("global R2 part semaphore closed".into())
                            })?;
                        let tail_offset = mp.dispatched_bytes;
                        let tail_part_number = mp.next_part_number;
                        let f = file_opt
                            .as_ref()
                            .expect("spool file handle present")
                            .clone();
                        let tail_bytes =
                            tokio::task::spawn_blocking(move || -> io::Result<Bytes> {
                                let mut buf = vec![0u8; remaining as usize];
                                read_exact_at_file(&f, &mut buf, tail_offset)?;
                                Ok(Bytes::from(buf))
                            })
                            .await
                            .map_err(|e| StoreError::Http(format!("tail read task failed: {e}")))?
                            .map_err(StoreError::Io)?;

                        let etag = upload_part_with_retry(
                            &self.store,
                            &self.stats,
                            &entry.key,
                            &r2_upload_id,
                            tail_part_number,
                            tail_bytes,
                            self.config.r2_commit_retries,
                            self.config.r2_commit_retry_backoff,
                        )
                        .await?;
                        mp.completed_parts.push((tail_part_number, etag));
                    }

                    mp.completed_parts.sort_by_key(|(num, _)| *num);
                    self.complete_multipart_with_retry(
                        &entry.key,
                        &r2_upload_id,
                        &mp.completed_parts,
                    )
                    .await?;
                    return Ok(());
                }
            }

            // Fallback: artifact was smaller than `r2_part_size` (no multipart started); use single `put_file`.
            drop(file_opt);
            self.commit_spool_to_r2(&entry, total_bytes, &content_type, &digest_hex, expires_at)
                .await
        }
        .await;

        if let Err(err) = commit_result {
            drop(_commit_pin);
            entry
                .mark_failed_and_abort(format!("R2 commit failed: {err}"))
                .await;
            return Err(SpoolError::Store(err));
        }

        self.mark_entry_ready(&entry, total_bytes, &digest_hex);
        drop(_commit_pin);

        Ok(UploadCompleteResponse {
            key: entry.key.clone(),
            upload_id,
            state: ArtifactPhase::Ready,
            size_bytes: total_bytes,
            sha256: digest_hex,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    /// Initialize a hybrid direct-to-R2 presigned multipart upload (`POST /v1/direct-r2/init/{key}`).
    /// - If `size_bytes < direct_r2_min_bytes` OR an active `stream_lease` waiter is already
    ///   attached/reserved for `key`, returns `DirectR2InitResponse::RelayChunked` so the client
    ///   uses the cut-through relay!
    /// - Otherwise starts an R2 multipart upload, presigns `PUT` URLs for each part (`1..=N`),
    ///   registers the direct-R2 session without touching local spool disk, and returns `DirectR2`.
    pub async fn init_direct_r2_upload(
        &self,
        raw_key: &str,
        req: DirectR2InitRequest,
    ) -> Result<DirectR2InitResponse, SpoolError> {
        self.init_direct_r2_upload_as(raw_key, req, None).await
    }

    /// [`Self::init_direct_r2_upload`] for an authenticated uploader. The same uploader
    /// announcing the same bytes again has given up on its earlier session (soldr run
    /// 53125980816 lost the `upload_id` and got 409 until the session expired), so that
    /// session is replaced instead of blocking the key.
    pub async fn init_direct_r2_upload_as(
        &self,
        raw_key: &str,
        req: DirectR2InitRequest,
        uploader: Option<&str>,
    ) -> Result<DirectR2InitResponse, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        if req.size_bytes > self.config.max_artifact_bytes {
            return Err(SpoolError::PayloadTooLarge {
                max_bytes: self.config.max_artifact_bytes,
            });
        }
        let norm_sha = match req.sha256.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };
        let ttl = clamp_ttl(
            req.ttl_secs,
            self.config.default_ttl_secs,
            self.config.max_ttl_secs,
        );
        let now_utc = Utc::now();
        let requested_expires_at = now_utc + chrono::Duration::seconds(ttl as i64);
        let content_type = req
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_string());

        // Clean restart: the uploader that owns a live direct-to-R2 session (it presents that
        // session's `upload_id`) lost its multipart upload (`NoSuchUpload`, expired part URL).
        // Fail the old session and abort its R2 multipart upload so a brand-new one is created
        // below and every part is re-sent; a stale UploadId is never resumed.
        if let Some(restart_uid) = req
            .restart_upload_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            self.fail_live_direct_r2_session(
                &key,
                restart_uid,
                "direct-to-R2 session restarted by its uploader",
            )
            .await;
        }

        let abandoned = match (uploader, norm_sha.as_deref()) {
            (Some(uploader), Some(sha)) => self.entries.read().await.get(&key).and_then(|e| {
                let st = e.state.lock().unwrap_or_else(|e| e.into_inner());
                (matches!(st.phase, ArtifactPhase::Uploading)
                    && st.is_direct_r2
                    && st.uploader.as_deref() == Some(uploader)
                    && st.expected_sha256.as_deref() == Some(sha)
                    && st.expected_size == Some(req.size_bytes))
                .then(|| st.upload_id.clone())
            }),
            _ => None,
        };
        if let Some(upload_id) = abandoned {
            self.fail_live_direct_r2_session(
                &key,
                &upload_id,
                "replaced by its uploader's re-init",
            )
            .await;
        }

        // Check existing entry state & active stream_lease waiters.
        let (existing_pending_uid, existing_pending_expires_at) = {
            let map = self.entries.read().await;
            if let Some(existing) = map.get(&key) {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                st.reservations.retain(|_, dl| *dl > now);
                match st.phase {
                    ArtifactPhase::Pending => {
                        let has_waiter = existing.active_stream_leases.load(Ordering::Acquire) > 0
                            || !st.reservations.is_empty();
                        if has_waiter {
                            self.metrics
                                .direct_r2_fallbacks_to_relay
                                .fetch_add(1, Ordering::Relaxed);
                            self.stats
                                .direct_r2_fallbacks_to_relay
                                .fetch_add(1, Ordering::Relaxed);
                            return Ok(DirectR2InitResponse::RelayChunked {
                                key,
                                upload_id: Some(st.upload_id.clone()),
                                reason:
                                    "active stream_lease waiter attached; use cut-through relay"
                                        .into(),
                            });
                        }
                        (Some(st.upload_id.clone()), Some(st.expires_at))
                    }
                    ArtifactPhase::Uploading | ArtifactPhase::Committing | ArtifactPhase::Ready => {
                        return Err(SpoolError::Conflict(key));
                    }
                    ArtifactPhase::Failed => (None, None),
                }
            } else {
                (None, None)
            }
        };

        let expires_at = if req.ttl_secs.is_some() {
            requested_expires_at
        } else {
            existing_pending_expires_at.unwrap_or(requested_expires_at)
        };

        if req.size_bytes < self.config.direct_r2_min_bytes || req.size_bytes == 0 {
            self.metrics
                .direct_r2_fallbacks_to_relay
                .fetch_add(1, Ordering::Relaxed);
            self.stats
                .direct_r2_fallbacks_to_relay
                .fetch_add(1, Ordering::Relaxed);
            return Ok(DirectR2InitResponse::RelayChunked {
                key,
                upload_id: existing_pending_uid,
                reason: format!(
                    "size_bytes ({}) below direct_r2 threshold ({})",
                    req.size_bytes, self.config.direct_r2_min_bytes
                ),
            });
        }

        let r2_upload_id = self
            .create_multipart_with_retry(&key, &content_type, norm_sha.as_deref(), Some(expires_at))
            .await?;

        let min_part_for_limit = req.size_bytes.div_ceil(MAX_S3_MULTIPART_PARTS);
        let part_size = self.config.r2_part_size.max(min_part_for_limit).max(1);
        let mut parts = Vec::new();
        let mut offset = 0u64;
        let mut part_number = 1u32;
        while offset < req.size_bytes {
            let size = part_size.min(req.size_bytes - offset);
            let url = match self.store.presign_upload_part_url(
                &key,
                &r2_upload_id,
                part_number,
                self.config
                    .presign_ttl_secs
                    .max(self.config.direct_r2_session_timeout.as_secs()),
            ) {
                Ok(u) => u,
                Err(e) => {
                    let _ = self.store.abort_multipart_upload(&key, &r2_upload_id).await;
                    return Err(SpoolError::Store(e));
                }
            };
            parts.push(DirectR2PartUrl {
                part_number,
                offset,
                size,
                url,
            });
            offset += size;
            part_number += 1;
        }

        // Register or upgrade entry under write lock (re-checking for concurrent waiters!).
        enum RegisterDirectOutcome {
            Registered(String),
            RelayBecauseWaiter(String),
            Conflict,
        }

        let reg_outcome = {
            let mut map = self.entries.write().await;
            if let Some(existing) = map.get(&key).cloned() {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                st.reservations.retain(|_, dl| *dl > now);
                match st.phase {
                    ArtifactPhase::Pending => {
                        let has_waiter = existing.active_stream_leases.load(Ordering::Acquire) > 0
                            || !st.reservations.is_empty();
                        if has_waiter {
                            RegisterDirectOutcome::RelayBecauseWaiter(st.upload_id.clone())
                        } else {
                            st.phase = ArtifactPhase::Uploading;
                            st.content_type = content_type;
                            st.expected_size = Some(req.size_bytes);
                            st.expected_sha256 = norm_sha.clone();
                            st.expires_at = expires_at;
                            st.last_activity = Instant::now();
                            st.spool_present = false;
                            st.is_chunked = false;
                            st.is_direct_r2 = true;
                            st.r2_multipart_upload_id = Some(r2_upload_id.clone());
                            let prog = UploadProgress {
                                phase: ArtifactPhase::Uploading,
                                written_bytes: 0,
                                expected_size: Some(req.size_bytes),
                                final_size: None,
                                sha256: norm_sha,
                                error: None,
                            };
                            let _ = existing.progress_tx.send_replace(prog);
                            RegisterDirectOutcome::Registered(st.upload_id.clone())
                        }
                    }
                    ArtifactPhase::Uploading | ArtifactPhase::Committing | ArtifactPhase::Ready => {
                        RegisterDirectOutcome::Conflict
                    }
                    ArtifactPhase::Failed => {
                        drop(st);
                        let entry = self.make_direct_r2_entry(
                            &key,
                            req.size_bytes,
                            norm_sha,
                            expires_at,
                            content_type,
                            r2_upload_id.clone(),
                        );
                        let uid = entry
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .upload_id
                            .clone();
                        map.insert(key.clone(), entry);
                        self.maybe_prune_terminal_entries_locked(&mut map);
                        RegisterDirectOutcome::Registered(uid)
                    }
                }
            } else {
                let entry = self.make_direct_r2_entry(
                    &key,
                    req.size_bytes,
                    norm_sha,
                    expires_at,
                    content_type,
                    r2_upload_id.clone(),
                );
                let uid = entry
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .upload_id
                    .clone();
                map.insert(key.clone(), entry);
                self.maybe_prune_terminal_entries_locked(&mut map);
                RegisterDirectOutcome::Registered(uid)
            }
        };

        let upload_id = match reg_outcome {
            RegisterDirectOutcome::Registered(uid) => uid,
            RegisterDirectOutcome::RelayBecauseWaiter(uid) => {
                let _ = self.store.abort_multipart_upload(&key, &r2_upload_id).await;
                self.metrics
                    .direct_r2_fallbacks_to_relay
                    .fetch_add(1, Ordering::Relaxed);
                self.stats
                    .direct_r2_fallbacks_to_relay
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(DirectR2InitResponse::RelayChunked {
                    key,
                    upload_id: Some(uid),
                    reason: "active stream_lease waiter attached; use cut-through relay".into(),
                });
            }
            RegisterDirectOutcome::Conflict => {
                let _ = self.store.abort_multipart_upload(&key, &r2_upload_id).await;
                return Err(SpoolError::Conflict(key));
            }
        };

        self.metrics.uploads_started.fetch_add(1, Ordering::Relaxed);
        self.stats.uploads_started.fetch_add(1, Ordering::Relaxed);
        if let Some(entry) = self.entries.read().await.get(&key) {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.upload_id == upload_id {
                st.uploader = uploader.map(str::to_string);
            }
        }

        Ok(DirectR2InitResponse::DirectR2 {
            key,
            upload_id,
            r2_upload_id,
            part_size,
            parts,
            expires_at: expires_at.to_rfc3339(),
        })
    }

    /// Fail the live direct-to-R2 session for `key` whose `upload_id` matches, aborting its R2
    /// multipart upload. Returns `true` if such a session existed. Sessions in any other phase
    /// (committing, ready, relay uploads) and other uploaders' sessions are left untouched.
    async fn fail_live_direct_r2_session(&self, key: &str, upload_id: &str, reason: &str) -> bool {
        let live = {
            let map = self.entries.read().await;
            map.get(key)
                .filter(|existing| {
                    let st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                    matches!(st.phase, ArtifactPhase::Uploading)
                        && st.is_direct_r2
                        && st.upload_id == upload_id
                })
                .cloned()
        };
        let Some(old) = live else {
            return false;
        };
        warn!(
            key,
            upload_id, reason, "failing direct-to-R2 session and aborting its multipart upload"
        );
        old.mark_failed_and_abort(reason.to_string()).await;
        true
    }

    /// Abort a direct-to-R2 session at its uploader's request
    /// (`POST /v1/direct-r2/abort/{key}`), so a later `init` starts cleanly instead of
    /// answering 409 Conflict until the janitor reaps the dead session.
    pub async fn abort_direct_r2_upload(
        &self,
        raw_key: &str,
        upload_id: &str,
    ) -> Result<bool, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        Ok(self
            .fail_live_direct_r2_session(
                &key,
                upload_id.trim(),
                "direct-to-R2 session aborted by its uploader",
            )
            .await)
    }

    fn make_direct_r2_entry(
        &self,
        key: &str,
        size_bytes: u64,
        expected_sha256: Option<String>,
        expires_at: DateTime<Utc>,
        content_type: String,
        r2_upload_id: String,
    ) -> Arc<ArtifactEntry> {
        let now_utc = Utc::now();
        let spool_id = Uuid::new_v4().to_string();
        let upload_id = Uuid::new_v4().to_string();
        let spool_path = self.config.spool_dir.join(format!("{spool_id}.spool"));
        let (progress_tx, _) = watch::channel(UploadProgress {
            phase: ArtifactPhase::Uploading,
            written_bytes: 0,
            expected_size: Some(size_bytes),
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
                content_type,
                expected_size: Some(size_bytes),
                expected_sha256,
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
                is_direct_r2: true,
                r2_multipart_upload_id: Some(r2_upload_id),
                reservations: HashMap::new(),
                uploader: None,
            }),
            chunked_writer: tokio::sync::Mutex::new(None),
            progress_tx,
            active_stream_leases: AtomicUsize::new(0),
            spool_unlinked: AtomicBool::new(true),
            spool_bytes_tracked: AtomicU64::new(0),
            store: self.store.clone(),
            metrics: self.metrics.clone(),
            stats: self.stats.clone(),
        })
    }

    /// Finalize a direct-to-R2 presigned multipart upload (`POST /v1/direct-r2/complete/{key}`):
    /// completes multipart in R2, verifies the object via `head_object`, and transitions the entry
    /// directly to `Ready` (zero bytes touch local spool disk).
    pub async fn complete_direct_r2_upload(
        &self,
        raw_key: &str,
        req: DirectR2CompleteRequest,
    ) -> Result<UploadCompleteResponse, SpoolError> {
        let key =
            validate_artifact_key(raw_key).map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        let norm_sha = match req.sha256.as_deref() {
            Some(s) if !s.trim().is_empty() => {
                Some(validate_sha256_hex(s).map_err(|e| SpoolError::BadRequest(e.to_string()))?)
            }
            _ => None,
        };
        if req.parts.is_empty() {
            return Err(SpoolError::BadRequest(
                "parts list must not be empty".into(),
            ));
        }

        let entry = match self.entries.read().await.get(&key).cloned() {
            Some(e) => e,
            None => self.lookup_or_hydrate(&key).await?,
        };

        enum DirectCompletePrep {
            AlreadyReady(UploadCompleteResponse),
            Proceed {
                r2_upload_id: String,
                expected_size: Option<u64>,
                expected_sha: Option<String>,
                expires_at: DateTime<Utc>,
            },
            Err(SpoolError),
            FailSizeMismatch {
                expected: u64,
                actual: u64,
            },
            FailDigestMismatch {
                expected: String,
                actual: String,
            },
        }

        let prep = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            match st.phase {
                ArtifactPhase::Ready => {
                    if req.upload_id == st.upload_id {
                        DirectCompletePrep::AlreadyReady(UploadCompleteResponse {
                            key: entry.key.clone(),
                            upload_id: st.upload_id.clone(),
                            state: ArtifactPhase::Ready,
                            size_bytes: st.final_size.unwrap_or(st.written_bytes),
                            sha256: st.sha256.clone().unwrap_or_default(),
                            expires_at: st.expires_at.to_rfc3339(),
                        })
                    } else {
                        DirectCompletePrep::Err(SpoolError::Conflict(key.clone()))
                    }
                }
                ArtifactPhase::Failed => DirectCompletePrep::Err(SpoolError::UploadFailed(
                    st.error.clone().unwrap_or_else(|| "upload failed".into()),
                )),
                ArtifactPhase::Committing => DirectCompletePrep::Err(SpoolError::Conflict(
                    format!("{key} is already committing"),
                )),
                ArtifactPhase::Pending => DirectCompletePrep::Err(SpoolError::Conflict(format!(
                    "{key} has not initialized a direct-to-R2 upload"
                ))),
                ArtifactPhase::Uploading => {
                    if !st.is_direct_r2 {
                        DirectCompletePrep::Err(SpoolError::Conflict(format!(
                            "{key} is not a direct-to-R2 upload session"
                        )))
                    } else if st.upload_id != req.upload_id {
                        DirectCompletePrep::Err(SpoolError::Conflict(format!(
                            "upload_id mismatch for {key}"
                        )))
                    } else if let (Some(init_sz), Some(comp_sz)) =
                        (st.expected_size, req.size_bytes)
                    {
                        if init_sz != comp_sz {
                            DirectCompletePrep::FailSizeMismatch {
                                expected: init_sz,
                                actual: comp_sz,
                            }
                        } else if let (Some(ref init_sha), Some(ref comp_sha)) =
                            (&st.expected_sha256, &norm_sha)
                        {
                            if init_sha != comp_sha {
                                DirectCompletePrep::FailDigestMismatch {
                                    expected: init_sha.clone(),
                                    actual: comp_sha.clone(),
                                }
                            } else if let Some(r2_uid) = st.r2_multipart_upload_id.clone() {
                                st.phase = ArtifactPhase::Committing;
                                st.last_activity = Instant::now();
                                DirectCompletePrep::Proceed {
                                    r2_upload_id: r2_uid,
                                    expected_size: req.size_bytes.or(st.expected_size),
                                    expected_sha: norm_sha
                                        .clone()
                                        .or_else(|| st.expected_sha256.clone()),
                                    expires_at: st.expires_at,
                                }
                            } else {
                                DirectCompletePrep::Err(SpoolError::Conflict(format!(
                                    "missing r2_upload_id for {key}"
                                )))
                            }
                        } else if let Some(r2_uid) = st.r2_multipart_upload_id.clone() {
                            st.phase = ArtifactPhase::Committing;
                            st.last_activity = Instant::now();
                            DirectCompletePrep::Proceed {
                                r2_upload_id: r2_uid,
                                expected_size: req.size_bytes.or(st.expected_size),
                                expected_sha: norm_sha
                                    .clone()
                                    .or_else(|| st.expected_sha256.clone()),
                                expires_at: st.expires_at,
                            }
                        } else {
                            DirectCompletePrep::Err(SpoolError::Conflict(format!(
                                "missing r2_upload_id for {key}"
                            )))
                        }
                    } else if let (Some(ref init_sha), Some(ref comp_sha)) =
                        (&st.expected_sha256, &norm_sha)
                    {
                        if init_sha != comp_sha {
                            DirectCompletePrep::FailDigestMismatch {
                                expected: init_sha.clone(),
                                actual: comp_sha.clone(),
                            }
                        } else if let Some(r2_uid) = st.r2_multipart_upload_id.clone() {
                            st.phase = ArtifactPhase::Committing;
                            st.last_activity = Instant::now();
                            DirectCompletePrep::Proceed {
                                r2_upload_id: r2_uid,
                                expected_size: req.size_bytes.or(st.expected_size),
                                expected_sha: norm_sha
                                    .clone()
                                    .or_else(|| st.expected_sha256.clone()),
                                expires_at: st.expires_at,
                            }
                        } else {
                            DirectCompletePrep::Err(SpoolError::Conflict(format!(
                                "missing r2_upload_id for {key}"
                            )))
                        }
                    } else if let Some(r2_uid) = st.r2_multipart_upload_id.clone() {
                        st.phase = ArtifactPhase::Committing;
                        st.last_activity = Instant::now();
                        DirectCompletePrep::Proceed {
                            r2_upload_id: r2_uid,
                            expected_size: req.size_bytes.or(st.expected_size),
                            expected_sha: norm_sha.clone().or_else(|| st.expected_sha256.clone()),
                            expires_at: st.expires_at,
                        }
                    } else {
                        DirectCompletePrep::Err(SpoolError::Conflict(format!(
                            "missing r2_upload_id for {key}"
                        )))
                    }
                }
            }
        };

        let (r2_upload_id, expected_size, expected_sha, expires_at) = match prep {
            DirectCompletePrep::AlreadyReady(resp) => return Ok(resp),
            DirectCompletePrep::Err(e) => return Err(e),
            DirectCompletePrep::FailSizeMismatch { expected, actual } => {
                entry
                    .mark_failed_and_abort(format!(
                        "size mismatch: expected {expected}, got {actual}"
                    ))
                    .await;
                return Err(SpoolError::SizeMismatch { expected, actual });
            }
            DirectCompletePrep::FailDigestMismatch { expected, actual } => {
                entry
                    .mark_failed_and_abort(format!(
                        "digest mismatch: expected {expected}, got {actual}"
                    ))
                    .await;
                return Err(SpoolError::DigestMismatch { expected, actual });
            }
            DirectCompletePrep::Proceed {
                r2_upload_id,
                expected_size,
                expected_sha,
                expires_at,
            } => (r2_upload_id, expected_size, expected_sha, expires_at),
        };

        let mut parts: Vec<(u32, String)> = req
            .parts
            .into_iter()
            .map(|p| (p.part_number, p.etag))
            .collect();
        parts.sort_by_key(|(num, _)| *num);

        if let Err(err) = self
            .complete_multipart_with_retry(&entry.key, &r2_upload_id, &parts)
            .await
        {
            entry
                .mark_failed_and_abort(format!("direct-R2 complete failed: {err}"))
                .await;
            return Err(SpoolError::Store(err));
        }

        // Verify committed object via HEAD in R2!
        let head = match self.store.head_object(&entry.key).await {
            Ok(Some(h)) => h,
            Ok(None) => {
                entry
                    .mark_failed_and_abort("direct-R2 object missing after complete")
                    .await;
                return Err(SpoolError::Store(StoreError::S3Status {
                    status: 404,
                    body: format!("object {key} missing after CompleteMultipartUpload"),
                }));
            }
            Err(err) => {
                entry
                    .mark_failed_and_abort(format!("direct-R2 head verification failed: {err}"))
                    .await;
                return Err(SpoolError::Store(err));
            }
        };

        if let Some(exp_sz) = expected_size {
            if head.size_bytes != exp_sz {
                let _ = self.store.delete_object(&entry.key).await;
                entry
                    .mark_failed_and_abort(format!(
                        "direct-R2 size mismatch: expected {exp_sz}, got {}",
                        head.size_bytes
                    ))
                    .await;
                return Err(SpoolError::SizeMismatch {
                    expected: exp_sz,
                    actual: head.size_bytes,
                });
            }
        }

        let final_sha = expected_sha.or(head.sha256).unwrap_or_default();

        self.stats
            .bytes_uploaded_total
            .fetch_add(head.size_bytes, Ordering::Relaxed);
        self.metrics
            .direct_r2_uploads_completed
            .fetch_add(1, Ordering::Relaxed);
        self.metrics
            .direct_r2_bytes_uploaded
            .fetch_add(head.size_bytes, Ordering::Relaxed);
        self.stats
            .direct_r2_uploads_completed
            .fetch_add(1, Ordering::Relaxed);
        self.stats
            .direct_r2_bytes_uploaded
            .fetch_add(head.size_bytes, Ordering::Relaxed);
        self.mark_entry_ready(&entry, head.size_bytes, &final_sha);

        Ok(UploadCompleteResponse {
            key: entry.key.clone(),
            upload_id: req.upload_id,
            state: ArtifactPhase::Ready,
            size_bytes: head.size_bytes,
            sha256: final_sha,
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
                    is_direct_r2: false,
                    r2_multipart_upload_id: None,
                    reservations: HashMap::new(),
                    uploader: None,
                }),
                chunked_writer: tokio::sync::Mutex::new(None),
                progress_tx,
                active_stream_leases: AtomicUsize::new(0),
                spool_unlinked: AtomicBool::new(true),
                spool_bytes_tracked: AtomicU64::new(0),
                store: self.store.clone(),
                metrics: self.metrics.clone(),
                stats: self.stats.clone(),
            });
            let mut map = self.entries.write().await;
            let inserted = map.entry(key).or_insert_with(|| entry).clone();
            self.maybe_prune_terminal_entries_locked(&mut map);
            return Ok(inserted);
        }

        Err(SpoolError::NotFound(key))
    }

    /// A new reader must not wait on a relay upload that stopped sending. The upload
    /// itself is left alone, so a producer that was only slow can still finish.
    fn reject_abandoned_relay(&self, key: &str, st: &EntryState) -> Result<(), SpoolError> {
        let idle = st.last_activity.elapsed();
        if matches!(st.phase, ArtifactPhase::Uploading)
            && !st.is_direct_r2
            && idle >= self.config.abandoned_upload_after
        {
            return Err(SpoolError::UploadFailed(format!(
                "upload of {key} sent no bytes for {}s",
                idle.as_secs()
            )));
        }
        Ok(())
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
        self.reject_abandoned_relay(&entry.key, &st)?;
        match st.phase {
            ArtifactPhase::Ready => {
                let size_bytes = st.final_size.unwrap_or(st.written_bytes);
                let sha256 = st.sha256.clone();
                drop(st);
                // Before signing: the janitor must never see a URL without its grant.
                self.janitor_state
                    .grant_redirect(&entry.key, self.config.presign_ttl_secs);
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
                if st.is_direct_r2 {
                    return Err(SpoolError::Conflict(format!(
                        "{} is uploading directly to R2; retry once ready",
                        entry.key
                    )));
                }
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
            self.reject_abandoned_relay(&entry.key, &st)?;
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
                    let _ = had_valid_reservation;
                    let size_bytes = st.final_size.unwrap_or(st.written_bytes);
                    let sha256 = st.sha256.clone();
                    drop(st);
                    entry.maybe_unlink_spool();
                    // Before signing: the janitor must never see a URL without its grant.
                    self.janitor_state
                        .grant_redirect(&entry.key, self.config.presign_ttl_secs);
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
                    if st.is_direct_r2 {
                        return Err(SpoolError::Conflict(format!(
                            "{} is uploading directly to R2; retry once ready",
                            entry.key
                        )));
                    }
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
            entry.mark_failed_and_abort("artifact deleted").await;
            entry.maybe_unlink_spool();
        }
        let r2_existed = self.store.head_object(&key).await?.is_some();
        if r2_existed {
            self.store.delete_object(&key).await?;
        }
        Ok(removed.is_some() || r2_existed)
    }

    /// Purge all objects under a validated prefix (`<seg1>/<seg2>/...`) from R2 and remove
    /// matching idle registry entries (`Ready`/`Failed` with 0 active leases and no reservations).
    /// Requires at least 2 non-empty path segments to prevent accidental bucket wipes.
    pub async fn delete_prefix(
        &self,
        raw_prefix: &str,
    ) -> Result<DeletePrefixResponse, SpoolError> {
        let normalized = validate_artifact_prefix(raw_prefix)
            .map_err(|e| SpoolError::BadRequest(e.to_string()))?;
        let segment_count = normalized
            .trim_end_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .count();
        if segment_count < 2 {
            return Err(SpoolError::BadRequest(format!(
                "prefix '{normalized}' must contain at least 2 path segments (e.g. <repo>/<run_id>)"
            )));
        }

        // Delete matching R2 objects first so concurrent readers cannot re-hydrate deleted objects.
        let objects = self.store.list_objects(Some(&normalized)).await?;
        let mut deleted_r2_objects = 0u64;
        let mut bytes_reclaimed = 0u64;
        for obj in objects {
            if !obj.key.starts_with(&normalized) {
                continue;
            }
            self.store.delete_object(&obj.key).await?;
            deleted_r2_objects += 1;
            bytes_reclaimed = bytes_reclaimed.saturating_add(obj.size_bytes);
        }

        // Remove matching idle entries from the in-memory registry (keep active/in-flight entries safe).
        let now_mono = Instant::now();
        let mut removed_entries = Vec::new();
        {
            let mut map = self.entries.write().await;
            let matching_idle_keys: Vec<String> = map
                .iter()
                .filter_map(|(k, ent)| {
                    if !k.starts_with(&normalized) {
                        return None;
                    }
                    if ent.active_stream_leases.load(Ordering::Acquire) > 0 {
                        return None;
                    }
                    let mut st = ent.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.reservations.retain(|_, dl| *dl > now_mono);
                    let idle = matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed)
                        && st.reservations.is_empty();
                    if idle {
                        Some(k.clone())
                    } else {
                        None
                    }
                })
                .collect();
            for k in matching_idle_keys {
                if let Some(ent) = map.remove(&k) {
                    removed_entries.push(ent);
                }
            }
        }
        let deleted_entries = removed_entries.len() as u64;
        for entry in removed_entries {
            entry.maybe_unlink_spool();
        }

        info!(
            prefix = %normalized,
            deleted_r2_objects,
            deleted_entries,
            bytes_reclaimed,
            "purged artifact prefix"
        );

        Ok(DeletePrefixResponse {
            prefix: normalized,
            deleted_r2_objects,
            deleted_entries,
            bytes_reclaimed,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn upload_part_with_retry(
    store: &Arc<dyn ObjectStore>,
    stats: &Arc<ServiceStats>,
    key: &str,
    upload_id: &str,
    part_number: u32,
    data: Bytes,
    retries: usize,
    backoff: Duration,
) -> Result<String, StoreError> {
    let mut last_err = None;
    for attempt in 0..=retries {
        if attempt > 0 {
            let shift = (attempt - 1).min(4) as u32;
            tokio::time::sleep(backoff * (1u32 << shift)).await;
        }
        match store
            .upload_part(key, upload_id, part_number, data.clone())
            .await
        {
            Ok(etag) => return Ok(etag),
            Err(e) => {
                stats.r2_commit_errors.fetch_add(1, Ordering::Relaxed);
                warn!(
                    key,
                    upload_id,
                    part_number,
                    attempt,
                    error = %e,
                    "R2 upload_part attempt failed"
                );
                last_err = Some(e);
            }
        }
    }
    Err(last_err.expect("at least one attempt"))
}

impl ArtifactMetrics {
    pub fn new_default() -> Self {
        Self::default()
    }
}

/// Async byte stream reading sequentially from a pinned disk spool, stalling cleanly
/// on `watch::Receiver<UploadProgress>` whenever it catches up to the uploader's
/// `contiguous_bytes` watermark.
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
                consecutive_zero_reads: 0,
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
                        // Open spool file lazily once at least 1 contiguous byte has been written.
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
                            st.consecutive_zero_reads += 1;
                            if st.consecutive_zero_reads > MAX_ZERO_READ_RETRIES {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    format!(
                                        "spool file unexpectedly truncated at offset {} (expected >= {} bytes)",
                                        st.offset, progress.written_bytes
                                    ),
                                ));
                            }
                            // Writer updated counter right before OS visibility? Back off briefly.
                            if st.consecutive_zero_reads <= 4 {
                                tokio::task::yield_now().await;
                            } else {
                                tokio::time::sleep(ZERO_READ_RETRY_DELAY).await;
                            }
                            continue;
                        }
                        st.consecutive_zero_reads = 0;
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
    consecutive_zero_reads: u32,
}

impl Stream for SpoolByteStream {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interval_set_merges_out_of_order_and_tracks_contiguous_prefix() {
        let mut set = IntervalSet::new();
        assert_eq!(set.contiguous_bytes(), 0);
        assert!(!set.has_gaps());

        // Chunk 2 arrives first: [200, 300)
        assert_eq!(set.uncovered_subranges(200, 300), vec![(200, 300)]);
        assert_eq!(set.insert(200, 300), 100);
        assert_eq!(set.contiguous_bytes(), 0);
        assert_eq!(set.max_end(), 300);
        assert!(set.has_gaps());

        // Chunk 0 arrives next: [0, 100)
        assert_eq!(set.insert(0, 100), 100);
        assert_eq!(set.contiguous_bytes(), 100);
        assert!(set.has_gaps());

        // Duplicate chunk 0: uncovered is empty, newly covered is 0
        assert!(set.contains_range(0, 100));
        assert!(set.uncovered_subranges(0, 100).is_empty());
        assert_eq!(set.insert(0, 100), 0);

        // Partial overlap [50, 150): only [100, 150) is uncovered
        assert_eq!(set.uncovered_subranges(50, 150), vec![(100, 150)]);
        assert_eq!(set.insert(50, 150), 50);
        assert_eq!(set.contiguous_bytes(), 150);
        assert!(set.has_gaps());

        // Gap closer [150, 200) bridges everything to [0, 300)
        assert_eq!(set.uncovered_subranges(150, 200), vec![(150, 200)]);
        assert_eq!(set.insert(150, 200), 50);
        assert_eq!(set.contiguous_bytes(), 300);
        assert_eq!(set.max_end(), 300);
        assert!(!set.has_gaps());
    }

    #[tokio::test]
    async fn spool_byte_stream_fails_cleanly_on_externally_truncated_spool_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = crate::memory_store::make_memory_store("https://r2.test.local/bucket");
        let reg = ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: tmp.path().join("spool"),
                ..Default::default()
            },
            store,
        )
        .await
        .unwrap();

        let (entry, mut file, mut guard) = reg
            .begin_upload(
                "soldr/14/truncated.bin",
                None,
                Some(65_536),
                None,
                None,
                None,
            )
            .await
            .unwrap();
        let mut hasher = Sha256::new();
        reg.append_chunk(&entry, &mut file, &mut hasher, &vec![0xABu8; 65_536])
            .await
            .unwrap();

        // Attach a live reader while entry is Uploading with written_bytes = 65_536.
        let outcome = reg
            .resolve_download("soldr/14/truncated.bin", None)
            .await
            .unwrap();
        let lease_guard = match outcome {
            ResolveOutcome::StreamSpool { guard, .. } => guard,
            ResolveOutcome::RedirectR2 { .. } => panic!("expected live stream spool"),
        };

        // Externally truncate the spool file to 16 KiB so reads beyond 16 KiB hit unexpected EOF.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&entry.spool_path)
            .unwrap()
            .set_len(16 * 1024)
            .unwrap();

        let mut stream = SpoolByteStream::new(lease_guard, None, Duration::from_secs(5));
        let mut received = 0usize;
        let err = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => received += chunk.len(),
                    Err(e) => return Some(e),
                }
            }
            None
        })
        .await
        .expect("SpoolByteStream must not spin forever on truncated spool file")
        .expect("expected UnexpectedEof error from truncated spool file");

        assert_eq!(received, 16 * 1024);
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);

        drop(stream);
        guard.disarm();
        drop(file);
        entry.mark_failed_and_abort("test cleanup").await;
    }

    #[tokio::test]
    async fn spool_bytes_live_exact_accounting_across_sparse_failed_and_concurrent_uploads() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = crate::memory_store::make_memory_store("https://r2.test.local/bucket");
        let reg = ArtifactRegistry::new(
            RegistryConfig {
                spool_dir: tmp.path().join("spool"),
                ..Default::default()
            },
            store,
        )
        .await
        .unwrap();

        // Upload A (sparse out-of-order): writes 16 KiB at offset 256 KiB -> physical file is
        // 272 KiB, while logical tracked bytes added to `spool_bytes_live` is 16 KiB.
        let entry_a = reg
            .register("soldr/14/sparse-a.tar", Some(300 * 1024), None, None, None)
            .await
            .unwrap();
        let uid_a = entry_a.state.lock().unwrap().upload_id.clone();
        reg.upload_chunk(
            ChunkUploadParams {
                raw_key: "soldr/14/sparse-a.tar",
                upload_id: Some(&uid_a),
                offset: 256 * 1024,
                expected_size: Some(300 * 1024),
                expected_sha256: None,
                ttl_secs: None,
                content_type: None,
            },
            &vec![0x11u8; 16 * 1024],
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::metadata(&entry_a.spool_path).unwrap().len(),
            272 * 1024
        );

        // Upload B (concurrent active upload): writes 64 KiB at offset 0.
        let entry_b = reg
            .register("soldr/14/live-b.tar", Some(64 * 1024), None, None, None)
            .await
            .unwrap();
        let uid_b = entry_b.state.lock().unwrap().upload_id.clone();
        reg.upload_chunk(
            ChunkUploadParams {
                raw_key: "soldr/14/live-b.tar",
                upload_id: Some(&uid_b),
                offset: 0,
                expected_size: Some(64 * 1024),
                expected_sha256: None,
                ttl_secs: None,
                content_type: None,
            },
            &vec![0x22u8; 64 * 1024],
        )
        .await
        .unwrap();

        assert_eq!(reg.metrics_snapshot().spool_bytes_live, 80 * 1024);

        // Fail and unlink sparse Upload A: MUST subtract exactly 16 KiB (leaving B's 64 KiB intact!).
        entry_a
            .mark_failed_and_abort("simulated sparse abort")
            .await;
        for _ in 0..40 {
            if reg.metrics_snapshot().spools_unlinked >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            reg.metrics_snapshot().spool_bytes_live,
            64 * 1024,
            "sparse failed upload unlink must subtract exact tracked bytes, not physical meta.len()"
        );

        // Complete Upload B and wait for unlink -> exact 0 spool_bytes_live!
        reg.complete_chunked_upload("soldr/14/live-b.tar", Some(&uid_b), Some(64 * 1024), None)
            .await
            .unwrap();
        for _ in 0..40 {
            if reg.metrics_snapshot().spools_unlinked >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(reg.metrics_snapshot().spool_bytes_live, 0);
    }
}
