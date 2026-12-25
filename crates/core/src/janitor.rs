use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::protocol::ArtifactPhase;
use crate::r2::{ObjectListItem, StoreError};
use crate::spool::{ArtifactEntry, ArtifactRegistry};

#[derive(Debug, Clone)]
pub struct JanitorConfig {
    /// How frequently the background spool sweep runs.
    pub spool_interval: Duration,
    /// How frequently the aggressive R2 bucket sweep runs.
    pub r2_interval: Duration,
    /// Maximum total bytes permitted in R2 before evicting oldest objects (default 8 GiB,
    /// staying safely below the 10 GB Cloudflare R2 free tier!).
    pub max_r2_bytes: u64,
    /// Maximum age for R2 objects lacking explicit `x-amz-meta-expires-at` (default 24h).
    pub fallback_r2_ttl: Duration,
    /// Abort incomplete S3 multipart uploads older than this duration (default 1h).
    pub multipart_abort_age: Duration,
    /// How long to retain `Failed` entries in memory before pruning metadata.
    pub failed_metadata_retention: Duration,
    /// The lifetime of a presigned download URL, as far as a restart is concerned. Redirect
    /// grants are in memory, so budget eviction is suspended for this long after the process
    /// starts, and TTL deletion waits this long after an object has expired: every URL handed
    /// out by a previous process has run out by then.
    pub restart_grace: Duration,
}

impl Default for JanitorConfig {
    fn default() -> Self {
        Self {
            spool_interval: Duration::from_secs(15),
            r2_interval: Duration::from_secs(300),
            max_r2_bytes: 8 * 1024 * 1024 * 1024, // 8 GiB
            fallback_r2_ttl: Duration::from_secs(24 * 3600),
            multipart_abort_age: Duration::from_secs(3600),
            failed_metadata_retention: Duration::from_secs(600),
            restart_grace: Duration::ZERO,
        }
    }
}

/// What the R2 pass remembers between runs. All of it is lost on restart.
#[derive(Debug)]
pub struct JanitorState {
    started: Instant,
    /// Latest end of the presigned download URLs handed out per key.
    redirect_grants: Mutex<HashMap<String, Instant>>,
    /// `x-amz-meta-expires-at` already read, per object version (`key`, `last_modified`).
    expiry_cache: Mutex<HashMap<String, CachedExpiry>>,
    /// Calls that failed last time: metadata reads and deletes by key, multipart aborts by
    /// upload id.
    failed_reads: Mutex<FailureLog>,
    failed_deletes: Mutex<FailureLog>,
    failed_aborts: Mutex<FailureLog>,
    /// When each key was last uploaded, kept apart from the registry entry, which a
    /// concurrent spool sweep may prune while an R2 pass is still running.
    commits: Mutex<HashMap<String, Instant>>,
}

/// Failed calls in the order they failed. Sorting by `rank` puts what never failed first and
/// then the one tried longest ago, so a few permanent failures cannot block the rest.
#[derive(Debug, Default)]
struct FailureLog {
    latest: u64,
    at: HashMap<String, u64>,
}

impl FailureLog {
    fn note(&mut self, id: &str, ok: bool) {
        if ok {
            self.at.remove(id);
        } else {
            self.latest += 1;
            self.at.insert(id.to_string(), self.latest);
        }
    }

    fn rank(&self, id: &str) -> Option<u64> {
        self.at.get(id).copied()
    }
}

fn lock(log: &Mutex<FailureLog>) -> std::sync::MutexGuard<'_, FailureLog> {
    log.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Debug, Clone, Copy)]
struct CachedExpiry {
    last_modified: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
}

impl Default for JanitorState {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            redirect_grants: Mutex::default(),
            expiry_cache: Mutex::default(),
            failed_reads: Mutex::default(),
            failed_deletes: Mutex::default(),
            failed_aborts: Mutex::default(),
            commits: Mutex::default(),
        }
    }
}

impl JanitorState {
    /// Record that a presigned download URL for `key` is valid for `ttl_secs` from now.
    pub(crate) fn grant_redirect(&self, key: &str, ttl_secs: u64) {
        // The same bounds `presign_get_url` applies to the URL itself.
        let end = Instant::now() + Duration::from_secs(ttl_secs.clamp(60, 7 * 24 * 3600));
        let mut grants = self
            .redirect_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur = grants.entry(key.to_string()).or_insert(end);
        *cur = (*cur).max(end);
    }

    /// Record that an upload of `key` has reached R2.
    pub(crate) fn record_commit(&self, key: &str) {
        let now = Instant::now();
        let mut commits = self.commits.lock().unwrap_or_else(|e| e.into_inner());
        // Far longer than any pass; only bounds the map.
        commits.retain(|_, at| now.duration_since(*at) < COMMIT_MEMORY);
        commits.insert(key.to_string(), now);
    }

    fn committed_since(&self, key: &str, since: Instant) -> bool {
        self.commits
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .is_some_and(|at| *at >= since)
    }

    fn read_failed_before(&self, key: &str) -> bool {
        lock(&self.failed_reads).rank(key).is_some()
    }

    fn redirect_open(&self, key: &str) -> bool {
        self.redirect_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .is_some_and(|end| *end > Instant::now())
    }

    /// Drop ended grants and cache lines for objects that are gone or were replaced.
    fn prune(&self, listed: &[ObjectListItem]) {
        let now = Instant::now();
        self.redirect_grants
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, end| *end > now);
        let versions: HashMap<&str, DateTime<Utc>> = listed
            .iter()
            .map(|o| (o.key.as_str(), o.last_modified))
            .collect();
        self.expiry_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, c| versions.get(k.as_str()) == Some(&c.last_modified));
        for log in [&self.failed_reads, &self.failed_deletes] {
            lock(log)
                .at
                .retain(|k, _| versions.contains_key(k.as_str()));
        }
    }
}

/// Unreadable objects named individually per pass; the counters cover the rest.
const MAX_UNREADABLE_WARNINGS: usize = 10;

/// Deadline for one `HEAD`, `DELETE` or abort; the HTTP client's own is sized for uploads.
pub(crate) const R2_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// After this many failures in a row, a pass stops reading metadata, deleting objects or
/// aborting multipart uploads (each counted on its own).
const MAX_CONSECUTIVE_FAILURES: usize = 3;

const COMMIT_MEMORY: Duration = Duration::from_secs(24 * 3600);

fn cached_expiry(registry: &ArtifactRegistry, key: &str) -> Option<CachedExpiry> {
    registry
        .janitor_state
        .expiry_cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key)
        .copied()
}

type ExpiryRead = Result<Option<CachedExpiry>, String>;

/// Read the stored expiry of each object, with `HEAD` at most once per object version.
/// `Ok(None)` means the object is gone; an object without a result was not read because
/// too many reads in a row had failed.
async fn read_expiries(
    registry: &ArtifactRegistry,
    mut objects: Vec<&ObjectListItem>,
    report: &mut JanitorReport,
) -> HashMap<String, ExpiryRead> {
    let state = &registry.janitor_state;
    // Stable, so still oldest-first among the keys that never failed.
    {
        let failed = lock(&state.failed_reads);
        objects.sort_by_key(|o| failed.rank(&o.key));
    }
    let mut reads = HashMap::new();
    let mut failures_in_a_row = 0;
    for obj in objects {
        if let Some(hit) = cached_expiry(registry, &obj.key) {
            reads.insert(obj.key.clone(), Ok(Some(hit)));
            continue;
        }
        if failures_in_a_row >= MAX_CONSECUTIVE_FAILURES {
            continue;
        }
        report.r2_metadata_reads += 1;
        let head =
            tokio::time::timeout(R2_CALL_TIMEOUT, registry.store.head_object(&obj.key)).await;
        let read = match head {
            Ok(Ok(head)) => Ok(head.map(|h| CachedExpiry {
                last_modified: obj.last_modified,
                expires_at: h.expires_at,
            })),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err(format!("no reply in {}s", R2_CALL_TIMEOUT.as_secs())),
        };
        lock(&state.failed_reads).note(&obj.key, read.is_ok());
        match &read {
            Ok(found) => {
                failures_in_a_row = 0;
                if let Some(found) = found {
                    state
                        .expiry_cache
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(obj.key.clone(), *found);
                }
            }
            Err(_) => failures_in_a_row += 1,
        }
        reads.insert(obj.key.clone(), read);
    }
    reads
}

async fn with_deadline(
    call: impl std::future::Future<Output = Result<(), StoreError>>,
) -> Result<(), String> {
    match tokio::time::timeout(R2_CALL_TIMEOUT, call).await {
        Ok(result) => result.map_err(|e| e.to_string()),
        Err(_) => Err(format!("no reply in {}s", R2_CALL_TIMEOUT.as_secs())),
    }
}

/// Delete one object, keeping the pass's count of failures in a row.
async fn delete_counted(
    registry: &ArtifactRegistry,
    key: &str,
    failures_in_a_row: &mut usize,
) -> Result<(), String> {
    let result = with_deadline(registry.store.delete_object(key)).await;
    lock(&registry.janitor_state.failed_deletes).note(key, result.is_ok());
    *failures_in_a_row = match result {
        Ok(()) => 0,
        Err(_) => *failures_in_a_row + 1,
    };
    result
}

/// Fresh check right before a delete: the pass's snapshot is as old as the pass itself. A key
/// uploaded since the pass began holds a newer object than the one that was listed.
async fn still_unpinned(registry: &ArtifactRegistry, key: &str, pass_started: Instant) -> bool {
    if registry.janitor_state.committed_since(key, pass_started) {
        return false;
    }
    let map = registry.entries.read().await;
    let Some(ent) = map.get(key) else {
        return true;
    };
    if ent.active_stream_leases.load(Ordering::Acquire) > 0 {
        return false;
    }
    let phase = ent.state.lock().unwrap_or_else(|e| e.into_inner()).phase;
    !matches!(
        phase,
        ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing
    )
}

/// Drop the metadata of a deleted object, unless a new upload has taken the key meanwhile.
async fn forget_entry(registry: &ArtifactRegistry, key: &str) {
    let mut map = registry.entries.write().await;
    let idle = map.get(key).is_some_and(|ent| {
        let st = ent.state.lock().unwrap_or_else(|e| e.into_inner());
        matches!(st.phase, ArtifactPhase::Ready | ArtifactPhase::Failed)
    });
    if idle {
        map.remove(key);
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct JanitorReport {
    pub dry_run: bool,
    pub stalled_pending_failed: usize,
    pub stalled_uploads_failed: usize,
    pub expired_reservations_pruned: usize,
    pub spools_unlinked: usize,
    pub metadata_entries_pruned: usize,
    pub r2_objects_scanned: usize,
    pub r2_bytes_before: u64,
    pub r2_bytes_after: u64,
    pub r2_expired_deleted: usize,
    pub r2_budget_evicted: usize,
    pub r2_multipart_aborted: usize,
    /// `HEAD` requests this pass sent to read object expiry.
    #[serde(default)]
    pub r2_metadata_reads: usize,
    /// Deletes and aborts not sent because they had started failing.
    #[serde(default)]
    pub r2_deletes_deferred: usize,
    /// Objects not read this pass because reads had started failing.
    #[serde(default)]
    pub r2_metadata_deferred: usize,
    /// Objects kept because their expiry could not be read.
    #[serde(default)]
    pub r2_metadata_unreadable: usize,
    #[serde(default)]
    pub r2_metadata_unreadable_bytes: u64,
    /// Objects kept, expired or over budget, because a presigned download URL is still valid.
    #[serde(default)]
    pub r2_redirect_protected: usize,
    /// Over budget, but eviction is suspended for `restart_grace`.
    #[serde(default)]
    pub r2_budget_deferred: bool,
    pub deleted_keys: Vec<String>,
    pub warnings: Vec<String>,
}

/// Run one aggressive janitor pass across local disk spools and (optionally) Cloudflare R2.
pub async fn run_janitor_sweep(
    registry: &ArtifactRegistry,
    jcfg: &JanitorConfig,
    dry_run: bool,
    include_r2: bool,
) -> Result<JanitorReport, StoreError> {
    let result = sweep(registry, jcfg, dry_run, include_r2).await;
    if include_r2 && !dry_run {
        registry.stats.record_r2_pass(result.as_ref().err());
    }
    result
}

async fn sweep(
    registry: &ArtifactRegistry,
    jcfg: &JanitorConfig,
    dry_run: bool,
    include_r2: bool,
) -> Result<JanitorReport, StoreError> {
    let mut report = JanitorReport {
        dry_run,
        ..Default::default()
    };

    let now_mono = Instant::now();
    let now_utc = Utc::now();

    // 1. Local spool & in-memory state pass.
    let entries_snapshot: Vec<_> = {
        let map = registry.entries.read().await;
        map.values().cloned().collect()
    };

    let mut to_prune: Vec<Arc<ArtifactEntry>> = Vec::new();
    for entry in entries_snapshot {
        let mut fail_reason: Option<(&'static str, String)> = None;
        {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            // Expire stale lease reservations.
            let before_res = st.reservations.len();
            st.reservations.retain(|_, dl| *dl > now_mono);
            report.expired_reservations_pruned += before_res - st.reservations.len();

            let idle = now_mono.saturating_duration_since(st.last_activity);
            match st.phase {
                ArtifactPhase::Pending if idle >= registry.config.pending_timeout => {
                    fail_reason = Some((
                        "pending",
                        format!("pending registration timed out after {}s", idle.as_secs()),
                    ));
                }
                // Direct-to-R2 sessions get no server traffic between init and complete (the
                // parts go straight to R2), so `last_activity` stays at the init time. Reaping
                // them on `upload_stall_timeout` aborted live multipart uploads (NoSuchUpload).
                ArtifactPhase::Uploading
                    if st.is_direct_r2 && idle >= registry.config.direct_r2_session_timeout =>
                {
                    fail_reason = Some((
                        "uploading",
                        format!(
                            "direct-to-R2 session not completed within {}s",
                            idle.as_secs()
                        ),
                    ));
                }
                ArtifactPhase::Uploading
                    if !st.is_direct_r2 && idle >= registry.config.upload_stall_timeout =>
                {
                    fail_reason = Some((
                        "uploading",
                        format!("upload stalled with no bytes for {}s", idle.as_secs()),
                    ));
                }
                ArtifactPhase::Failed
                    if idle >= jcfg.failed_metadata_retention
                        && entry.active_stream_leases.load(Ordering::Acquire) == 0
                        && st.reservations.is_empty() =>
                {
                    to_prune.push(entry.clone());
                }
                ArtifactPhase::Ready
                    if st.expires_at <= now_utc
                        && entry.active_stream_leases.load(Ordering::Acquire) == 0
                        && st.reservations.is_empty() =>
                {
                    to_prune.push(entry.clone());
                }
                _ => {}
            }
        }

        if let Some((kind, reason)) = fail_reason {
            if kind == "pending" {
                report.stalled_pending_failed += 1;
            } else {
                report.stalled_uploads_failed += 1;
            }
            if !dry_run {
                warn!(key = %entry.key, %reason, "janitor failing stalled artifact");
                entry.mark_failed_and_abort(reason).await;
            }
        }

        if !dry_run && entry.maybe_unlink_spool() {
            report.spools_unlinked += 1;
        }
    }

    if !dry_run {
        let mut map = registry.entries.write().await;
        for old in to_prune {
            // By identity: an abort awaited above gives a new upload time to take the key.
            let same = map.get(&old.key).is_some_and(|cur| Arc::ptr_eq(cur, &old));
            if same && old.active_stream_leases.load(Ordering::Acquire) == 0 {
                map.remove(&old.key);
                report.metadata_entries_pruned += 1;
            }
        }
        report.metadata_entries_pruned += registry.prune_terminal_entries_locked(&mut map, false);
    }

    if !include_r2 {
        registry.stats.record_janitor_sweep(report.clone(), false);
        return Ok(report);
    }

    // 2. Aggressive Cloudflare R2 pass: TTL expiry + byte-budget eviction + orphan multipart abort.
    // Snapshot pinned keys and cached expiry *before* listing, so that whatever is uploaded
    // later in the pass is recognised as new by `still_unpinned`.
    let mut active_keys = HashSet::new();
    let mut mem_exp_map = HashMap::new();
    for (k, ent) in registry.entries.read().await.iter() {
        let st = ent.state.lock().unwrap_or_else(|e| e.into_inner());
        let pinned = matches!(
            st.phase,
            ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing
        ) || ent.active_stream_leases.load(Ordering::Acquire) > 0;
        if pinned {
            active_keys.insert(k.clone());
        }
        // Only a `Ready` entry describes the object in R2; a failed re-upload does not.
        if st.phase == ArtifactPhase::Ready {
            mem_exp_map.insert(k.clone(), st.expires_at);
        }
    }

    let mut objects = registry.store.list_objects(None).await?;
    report.r2_objects_scanned = objects.len();
    report.r2_bytes_before = objects.iter().map(|o| o.size_bytes).sum();
    registry.janitor_state.prune(&objects);

    // Sort oldest-first so both TTL checks and budget eviction drop oldest artifacts first.
    objects.sort_by_key(|o| o.last_modified);
    // Except that objects whose delete failed go last (stable sort).
    {
        let failed = lock(&registry.janitor_state.failed_deletes);
        objects.sort_by_key(|o| failed.rank(&o.key));
    }

    let mut remaining = Vec::with_capacity(objects.len());
    // TTL deletion lags by one URL lifetime, for URLs issued before a restart.
    let expiry_now = chrono::Duration::from_std(jcfg.restart_grace)
        .ok()
        .and_then(|d| now_utc.checked_sub_signed(d))
        .unwrap_or(now_utc);
    let fallback_cutoff =
        expiry_now - chrono::Duration::from_std(jcfg.fallback_r2_ttl).unwrap_or_default();
    // No stored expiry can lie further than the TTL ceiling (plus an upload session) after the
    // object was written, so anything older is expired without reading its metadata. This also
    // bounds how long a permanently unreadable object stays.
    let max_lifetime = Duration::from_secs(
        registry
            .config
            .max_ttl_secs
            .max(registry.config.default_ttl_secs),
    )
    .saturating_add(registry.config.direct_r2_session_timeout)
    .max(jcfg.fallback_r2_ttl);
    let ceiling_cutoff = chrono::Duration::from_std(max_lifetime)
        .ok()
        .and_then(|d| expiry_now.checked_sub_signed(d));

    let unknown = objects
        .iter()
        .filter(|o| {
            !active_keys.contains(&o.key)
                && !mem_exp_map.contains_key(&o.key)
                && !ceiling_cutoff.is_some_and(|cutoff| o.last_modified <= cutoff)
        })
        .collect();
    let mut reads = read_expiries(registry, unknown, &mut report).await;
    let mut redirect_protected = HashSet::new();
    let mut delete_failures = 0;

    for obj in objects {
        if active_keys.contains(&obj.key) {
            remaining.push(obj);
            continue;
        }

        // Expiry: in-memory metadata, then the object's `x-amz-meta-expires-at`, and the
        // fallback TTL only for an object that carries none.
        let expired = if let Some(&exp) = mem_exp_map.get(&obj.key) {
            exp <= expiry_now
        } else if ceiling_cutoff.is_some_and(|cutoff| obj.last_modified <= cutoff) {
            true
        } else {
            let unreadable = match reads.remove(&obj.key) {
                Some(Ok(found)) => Ok(found),
                Some(Err(e)) => Err(Some(e)),
                None => Err(None),
            };
            match unreadable {
                Ok(Some(read)) => match read.expires_at {
                    Some(exp) => exp <= expiry_now,
                    None => obj.last_modified <= fallback_cutoff,
                },
                Ok(None) => continue,
                Err(error) => {
                    if error.is_some() || registry.janitor_state.read_failed_before(&obj.key) {
                        report.r2_metadata_unreadable += 1;
                        report.r2_metadata_unreadable_bytes += obj.size_bytes;
                    } else {
                        report.r2_metadata_deferred += 1;
                    }
                    if let Some(e) = error {
                        if report.warnings.len() < MAX_UNREADABLE_WARNINGS {
                            report
                                .warnings
                                .push(format!("head_object({}) failed, kept: {e}", obj.key));
                        }
                    }
                    false
                }
            }
        };

        if expired && still_unpinned(registry, &obj.key, now_mono).await {
            if registry.janitor_state.redirect_open(&obj.key) {
                redirect_protected.insert(obj.key.clone());
                remaining.push(obj);
                continue;
            }
            if delete_failures >= MAX_CONSECUTIVE_FAILURES {
                report.r2_deletes_deferred += 1;
                remaining.push(obj);
                continue;
            }
            report.r2_expired_deleted += 1;
            report.deleted_keys.push(obj.key.clone());
            if !dry_run {
                if let Err(e) = delete_counted(registry, &obj.key, &mut delete_failures).await {
                    report
                        .warnings
                        .push(format!("delete_object({}) failed: {e}", obj.key));
                } else {
                    forget_entry(registry, &obj.key).await;
                }
            }
        } else {
            remaining.push(obj);
        }
    }
    if report.r2_metadata_deferred > 0 {
        report.warnings.push(format!(
            "stopped reading object metadata after {MAX_CONSECUTIVE_FAILURES} failures in a row; {} objects not checked",
            report.r2_metadata_deferred
        ));
    }

    // Enforce R2 total byte budget (oldest-first eviction).
    let mut total_bytes: u64 = remaining.iter().map(|o| o.size_bytes).sum();
    if total_bytes > jcfg.max_r2_bytes
        && registry.janitor_state.started.elapsed() < jcfg.restart_grace
    {
        report.r2_budget_deferred = true;
        remaining.clear();
    }
    for obj in remaining {
        if total_bytes <= jcfg.max_r2_bytes || delete_failures >= MAX_CONSECUTIVE_FAILURES {
            break;
        }
        if active_keys.contains(&obj.key) || !still_unpinned(registry, &obj.key, now_mono).await {
            continue;
        }
        if registry.janitor_state.redirect_open(&obj.key) {
            redirect_protected.insert(obj.key.clone());
            continue;
        }
        total_bytes = total_bytes.saturating_sub(obj.size_bytes);
        report.r2_budget_evicted += 1;
        report.deleted_keys.push(obj.key.clone());
        if !dry_run {
            if let Err(e) = delete_counted(registry, &obj.key, &mut delete_failures).await {
                total_bytes = total_bytes.saturating_add(obj.size_bytes);
                report
                    .warnings
                    .push(format!("budget delete_object({}) failed: {e}", obj.key));
            } else {
                forget_entry(registry, &obj.key).await;
            }
        }
    }
    report.r2_bytes_after = total_bytes;
    report.r2_redirect_protected = redirect_protected.len();

    // 3. Abort orphaned incomplete S3 multipart uploads older than `multipart_abort_age`.
    let mp_cutoff =
        now_utc - chrono::Duration::from_std(jcfg.multipart_abort_age).unwrap_or_default();
    match registry.store.list_multipart_uploads().await {
        Ok(mut uploads) => {
            {
                let mut failed = lock(&registry.janitor_state.failed_aborts);
                let listed: HashSet<String> = uploads.iter().map(|u| u.upload_id.clone()).collect();
                failed.at.retain(|id, _| listed.contains(id));
                uploads.sort_by_key(|u| failed.rank(&u.upload_id));
            }
            let mut abort_failures = 0;
            for up in uploads {
                if up.initiated <= mp_cutoff
                    && !active_keys.contains(&up.key)
                    && still_unpinned(registry, &up.key, now_mono).await
                {
                    if abort_failures >= MAX_CONSECUTIVE_FAILURES {
                        report.r2_deletes_deferred += 1;
                        continue;
                    }
                    report.r2_multipart_aborted += 1;
                    if !dry_run {
                        let abort = registry
                            .store
                            .abort_multipart_upload(&up.key, &up.upload_id);
                        let result = with_deadline(abort).await;
                        lock(&registry.janitor_state.failed_aborts)
                            .note(&up.upload_id, result.is_ok());
                        match result {
                            Ok(()) => abort_failures = 0,
                            Err(e) => {
                                abort_failures += 1;
                                report.warnings.push(format!(
                                    "abort_multipart({} / {}) failed: {e}",
                                    up.key, up.upload_id
                                ));
                            }
                        }
                    }
                }
            }
        }
        Err(e) => {
            report
                .warnings
                .push(format!("list_multipart_uploads failed: {e}"));
        }
    }
    if report.r2_deletes_deferred > 0 {
        report.warnings.push(format!(
            "stopped deleting after {MAX_CONSECUTIVE_FAILURES} failures in a row; {} deletes not sent",
            report.r2_deletes_deferred
        ));
    }

    if report.r2_metadata_unreadable > 0 {
        warn!(
            objects = report.r2_metadata_unreadable,
            bytes = report.r2_metadata_unreadable_bytes,
            "kept R2 objects whose expiry could not be read"
        );
    }

    if report.r2_expired_deleted > 0
        || report.r2_budget_evicted > 0
        || report.r2_multipart_aborted > 0
        || report.stalled_uploads_failed > 0
    {
        info!(
            dry_run,
            spools_unlinked = report.spools_unlinked,
            r2_expired = report.r2_expired_deleted,
            r2_budget = report.r2_budget_evicted,
            mp_aborted = report.r2_multipart_aborted,
            r2_bytes_after = report.r2_bytes_after,
            "janitor sweep completed"
        );
    }

    registry.stats.record_janitor_sweep(report.clone(), true);
    Ok(report)
}
