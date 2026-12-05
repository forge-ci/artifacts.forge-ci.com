use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::protocol::ArtifactPhase;
use crate::r2::StoreError;
use crate::spool::ArtifactRegistry;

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
        }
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

    let mut keys_to_prune_meta = Vec::new();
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
                    keys_to_prune_meta.push(entry.key.clone());
                }
                ArtifactPhase::Ready
                    if st.expires_at <= now_utc
                        && entry.active_stream_leases.load(Ordering::Acquire) == 0
                        && st.reservations.is_empty() =>
                {
                    keys_to_prune_meta.push(entry.key.clone());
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
        for k in keys_to_prune_meta {
            if let Some(ent) = map.get(&k) {
                if ent.active_stream_leases.load(Ordering::Acquire) == 0 {
                    map.remove(&k);
                    report.metadata_entries_pruned += 1;
                }
            }
        }
        report.metadata_entries_pruned += registry.prune_terminal_entries_locked(&mut map, false);
    }

    if !include_r2 {
        registry.stats.record_janitor_sweep(report.clone(), false);
        return Ok(report);
    }

    // 2. Aggressive Cloudflare R2 pass: TTL expiry + byte-budget eviction + orphan multipart abort.
    let mut objects = registry.store.list_objects(None).await?;
    report.r2_objects_scanned = objects.len();
    report.r2_bytes_before = objects.iter().map(|o| o.size_bytes).sum();

    // Sort oldest-first so both TTL checks and budget eviction drop oldest artifacts first.
    objects.sort_by_key(|o| o.last_modified);

    // Gather keys currently pinned in memory (e.g. still active) and cached expiry timestamps
    // in a single read-lock pass so we never delete an active commit or re-lock per R2 object.
    let (active_keys, mem_exp_map): (HashSet<String>, HashMap<String, DateTime<Utc>>) = {
        let map = registry.entries.read().await;
        let mut active = HashSet::new();
        let mut exps = HashMap::with_capacity(map.len());
        for (k, ent) in map.iter() {
            let st = ent.state.lock().unwrap_or_else(|e| e.into_inner());
            let pinned = matches!(
                st.phase,
                ArtifactPhase::Pending | ArtifactPhase::Uploading | ArtifactPhase::Committing
            ) || ent.active_stream_leases.load(Ordering::Acquire) > 0;
            if pinned {
                active.insert(k.clone());
            }
            exps.insert(k.clone(), st.expires_at);
        }
        (active, exps)
    };

    let mut remaining = Vec::with_capacity(objects.len());
    let fallback_cutoff =
        now_utc - chrono::Duration::from_std(jcfg.fallback_r2_ttl).unwrap_or_default();

    for obj in objects {
        if active_keys.contains(&obj.key) {
            remaining.push(obj);
            continue;
        }

        // Determine expiry: prefer in-memory metadata, then HEAD `x-amz-meta-expires-at`, else fallback TTL.
        let mut expired = obj.last_modified <= fallback_cutoff;
        if let Some(&exp) = mem_exp_map.get(&obj.key) {
            expired = exp <= now_utc;
        } else if !expired {
            // Check object metadata if last_modified is recent (it may have a shorter per-artifact TTL).
            match registry.store.head_object(&obj.key).await {
                Ok(Some(head)) => {
                    if let Some(exp) = head.expires_at {
                        expired = exp <= now_utc;
                    }
                }
                Ok(None) => continue,
                Err(e) => {
                    report
                        .warnings
                        .push(format!("head_object({}) failed: {e}", obj.key));
                }
            }
        }

        if expired {
            report.r2_expired_deleted += 1;
            report.deleted_keys.push(obj.key.clone());
            if !dry_run {
                if let Err(e) = registry.store.delete_object(&obj.key).await {
                    report
                        .warnings
                        .push(format!("delete_object({}) failed: {e}", obj.key));
                } else {
                    registry.entries.write().await.remove(&obj.key);
                }
            }
        } else {
            remaining.push(obj);
        }
    }

    // Enforce R2 total byte budget (oldest-first eviction).
    let mut total_bytes: u64 = remaining.iter().map(|o| o.size_bytes).sum();
    for obj in remaining {
        if total_bytes <= jcfg.max_r2_bytes {
            break;
        }
        if active_keys.contains(&obj.key) {
            continue;
        }
        total_bytes = total_bytes.saturating_sub(obj.size_bytes);
        report.r2_budget_evicted += 1;
        report.deleted_keys.push(obj.key.clone());
        if !dry_run {
            if let Err(e) = registry.store.delete_object(&obj.key).await {
                total_bytes = total_bytes.saturating_add(obj.size_bytes);
                report
                    .warnings
                    .push(format!("budget delete_object({}) failed: {e}", obj.key));
            } else {
                registry.entries.write().await.remove(&obj.key);
            }
        }
    }
    report.r2_bytes_after = total_bytes;

    // 3. Abort orphaned incomplete S3 multipart uploads older than `multipart_abort_age`.
    let mp_cutoff =
        now_utc - chrono::Duration::from_std(jcfg.multipart_abort_age).unwrap_or_default();
    match registry.store.list_multipart_uploads().await {
        Ok(uploads) => {
            for up in uploads {
                if up.initiated <= mp_cutoff && !active_keys.contains(&up.key) {
                    report.r2_multipart_aborted += 1;
                    if !dry_run {
                        if let Err(e) = registry
                            .store
                            .abort_multipart_upload(&up.key, &up.upload_id)
                            .await
                        {
                            report.warnings.push(format!(
                                "abort_multipart({} / {}) failed: {e}",
                                up.key, up.upload_id
                            ));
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
