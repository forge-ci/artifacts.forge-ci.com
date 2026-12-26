use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::janitor::JanitorReport;
use crate::r2::StoreError;

/// Spool disk utilization warning threshold (percentage).
pub const SPOOL_DISK_HIGH_THRESHOLD_PCT: f64 = 75.0;

/// Spool disk utilization critical threshold (percentage).
pub const SPOOL_DISK_CRITICAL_THRESHOLD_PCT: f64 = 90.0;

/// Default process RSS warning threshold (384 MiB = 75% of 512 MiB Render Starter container).
pub const DEFAULT_RSS_WARN_BYTES: u64 = 384 * 1024 * 1024;

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Parse resident set size (bytes) from Linux `/proc/self/statm` contents and system page size.
pub fn parse_proc_statm_rss_bytes(statm_contents: &str, page_size: u64) -> Option<u64> {
    if page_size == 0 {
        return None;
    }
    let resident_pages: u64 = statm_contents.split_whitespace().nth(1)?.parse().ok()?;
    Some(resident_pages.saturating_mul(page_size))
}

/// Read current process RSS in bytes from `/proc/self/statm` on Linux.
#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
pub fn read_process_rss_bytes() -> Option<u64> {
    let contents = std::fs::read_to_string("/proc/self/statm").ok()?;
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page_size <= 0 {
        return None;
    }
    parse_proc_statm_rss_bytes(&contents, page_size as u64)
}

#[cfg(not(target_os = "linux"))]
pub fn read_process_rss_bytes() -> Option<u64> {
    None
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct DiskUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub utilization_pct: f64,
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
pub fn statvfs_disk_usage(path: &Path) -> DiskUsage {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return DiskUsage::default();
    };
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return DiskUsage::default();
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total_bytes = (stat.f_blocks as u64).saturating_mul(frsize);
    let free_bytes = (stat.f_bavail as u64).saturating_mul(frsize);
    let used_bytes = total_bytes.saturating_sub(free_bytes);
    let utilization_pct = if total_bytes > 0 {
        ((used_bytes as f64 / total_bytes as f64) * 10000.0).round() / 100.0
    } else {
        0.0
    };
    DiskUsage {
        total_bytes,
        used_bytes,
        free_bytes,
        utilization_pct,
    }
}

#[cfg(not(unix))]
pub fn statvfs_disk_usage(_path: &Path) -> DiskUsage {
    DiskUsage::default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JanitorSnapshot {
    pub completed_at_unix: u64,
    #[serde(flatten)]
    pub report: JanitorReport,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceAlert {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CountersSnapshot {
    pub uploads_started: u64,
    pub uploads_completed: u64,
    pub uploads_failed: u64,
    pub stream_leases_granted: u64,
    pub r2_redirects_granted: u64,
    pub bytes_uploaded_total: u64,
    pub bytes_streamed_total: u64,
    pub r2_commit_errors: u64,
    #[serde(default)]
    pub direct_r2_uploads_completed: u64,
    #[serde(default)]
    pub direct_r2_bytes_uploaded: u64,
    #[serde(default)]
    pub direct_r2_fallbacks_to_relay: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSummaryResponse {
    pub status: String,
    pub service: String,
    pub uptime_secs: u64,
    pub active_entries: usize,
    pub active_stream_leases: usize,
    pub spool_bytes_live: u64,
    pub spool_disk_total_bytes: u64,
    pub spool_disk_used_bytes: u64,
    pub spool_disk_free_bytes: u64,
    pub spool_utilization_pct: f64,
    #[serde(default)]
    pub process_rss_bytes: Option<u64>,
    pub max_r2_bytes: u64,
    pub r2_ttl_secs: u64,
    pub counters: CountersSnapshot,
    pub last_janitor_sweep: Option<JanitorSnapshot>,
    /// Unlike the sweep report, which every spool sweep refreshes, these describe R2 passes only.
    #[serde(default)]
    pub r2_last_success_unix: Option<u64>,
    #[serde(default)]
    pub r2_last_error: Option<String>,
    pub alerts: Vec<ServiceAlert>,
}

/// Atomic runtime telemetry & SLO state shared across the artifact service.
#[derive(Debug)]
pub struct ServiceStats {
    pub started_at_unix: u64,
    pub uploads_started: AtomicU64,
    pub uploads_completed: AtomicU64,
    pub uploads_failed: AtomicU64,
    pub stream_leases_granted: AtomicU64,
    pub r2_redirects_granted: AtomicU64,
    pub bytes_uploaded_total: AtomicU64,
    pub bytes_streamed_total: AtomicU64,
    pub r2_commit_errors: AtomicU64,
    pub direct_r2_uploads_completed: AtomicU64,
    pub direct_r2_bytes_uploaded: AtomicU64,
    pub direct_r2_fallbacks_to_relay: AtomicU64,
    pub last_janitor_sweep: RwLock<Option<JanitorSnapshot>>,
    /// End of the last R2 pass that succeeded (Unix seconds, 0 = never).
    pub r2_last_success_unix: AtomicU64,
    /// Error of the latest R2 pass, if it failed.
    pub r2_last_error: RwLock<Option<String>>,
    pub disk_usage_override: RwLock<Option<DiskUsage>>,
    pub process_rss_override: RwLock<Option<Option<u64>>>,
}

impl Default for ServiceStats {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceStats {
    pub fn new() -> Self {
        Self {
            started_at_unix: unix_now(),
            uploads_started: AtomicU64::new(0),
            uploads_completed: AtomicU64::new(0),
            uploads_failed: AtomicU64::new(0),
            stream_leases_granted: AtomicU64::new(0),
            r2_redirects_granted: AtomicU64::new(0),
            bytes_uploaded_total: AtomicU64::new(0),
            bytes_streamed_total: AtomicU64::new(0),
            r2_commit_errors: AtomicU64::new(0),
            direct_r2_uploads_completed: AtomicU64::new(0),
            direct_r2_bytes_uploaded: AtomicU64::new(0),
            direct_r2_fallbacks_to_relay: AtomicU64::new(0),
            last_janitor_sweep: RwLock::new(None),
            r2_last_success_unix: AtomicU64::new(0),
            r2_last_error: RwLock::new(None),
            disk_usage_override: RwLock::new(None),
            process_rss_override: RwLock::new(None),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        unix_now().saturating_sub(self.started_at_unix)
    }

    pub fn counters_snapshot(&self) -> CountersSnapshot {
        CountersSnapshot {
            uploads_started: self.uploads_started.load(Ordering::Relaxed),
            uploads_completed: self.uploads_completed.load(Ordering::Relaxed),
            uploads_failed: self.uploads_failed.load(Ordering::Relaxed),
            stream_leases_granted: self.stream_leases_granted.load(Ordering::Relaxed),
            r2_redirects_granted: self.r2_redirects_granted.load(Ordering::Relaxed),
            bytes_uploaded_total: self.bytes_uploaded_total.load(Ordering::Relaxed),
            bytes_streamed_total: self.bytes_streamed_total.load(Ordering::Relaxed),
            r2_commit_errors: self.r2_commit_errors.load(Ordering::Relaxed),
            direct_r2_uploads_completed: self.direct_r2_uploads_completed.load(Ordering::Relaxed),
            direct_r2_bytes_uploaded: self.direct_r2_bytes_uploaded.load(Ordering::Relaxed),
            direct_r2_fallbacks_to_relay: self.direct_r2_fallbacks_to_relay.load(Ordering::Relaxed),
        }
    }

    /// Record the outcome of one R2 pass (not of a spool sweep or a dry run).
    pub fn record_r2_pass(&self, error: Option<&StoreError>) {
        let mut last_error = self
            .r2_last_error
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *last_error = error.map(ToString::to_string);
        if error.is_none() {
            self.r2_last_success_unix
                .store(unix_now(), Ordering::Relaxed);
        }
    }

    pub fn r2_last_success(&self) -> Option<u64> {
        Some(self.r2_last_success_unix.load(Ordering::Relaxed)).filter(|t| *t > 0)
    }

    pub fn r2_last_error(&self) -> Option<String> {
        self.r2_last_error
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Record the latest janitor sweep snapshot.
    /// When `include_r2` is `false` (frequent local spool-only sweep), preserve R2 byte & object
    /// gauges from the previous R2 sweep so dashboard telemetry and budget alerts never flap to 0.
    pub fn record_janitor_sweep(&self, mut report: JanitorReport, include_r2: bool) {
        let mut guard = self
            .last_janitor_sweep
            .write()
            .unwrap_or_else(|e| e.into_inner());
        if !include_r2 {
            if let Some(prev) = guard.as_ref() {
                report.r2_objects_scanned = prev.report.r2_objects_scanned;
                report.r2_bytes_before = prev.report.r2_bytes_before;
                report.r2_bytes_after = prev.report.r2_bytes_after;
                report.r2_metadata_reads = prev.report.r2_metadata_reads;
                report.r2_deletes_deferred = prev.report.r2_deletes_deferred;
                report.r2_metadata_deferred = prev.report.r2_metadata_deferred;
                report.r2_metadata_unreadable = prev.report.r2_metadata_unreadable;
                report.r2_metadata_unreadable_bytes = prev.report.r2_metadata_unreadable_bytes;
                report.r2_redirect_protected = prev.report.r2_redirect_protected;
                report.r2_budget_deferred = prev.report.r2_budget_deferred;
                // Only the R2 pass warns; a spool sweep must not clear the alert seconds later.
                report.warnings = prev.report.warnings.clone();
            }
        }
        *guard = Some(JanitorSnapshot {
            completed_at_unix: unix_now(),
            report,
        });
    }

    pub fn last_janitor_snapshot(&self) -> Option<JanitorSnapshot> {
        self.last_janitor_sweep
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn disk_usage(&self, spool_dir: &Path) -> DiskUsage {
        if let Some(over) = *self
            .disk_usage_override
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return over;
        }
        statvfs_disk_usage(spool_dir)
    }

    /// Set a synthetic disk usage reading (primarily for deterministic SLO alert tests).
    pub fn set_disk_usage_override(&self, usage: Option<DiskUsage>) {
        *self
            .disk_usage_override
            .write()
            .unwrap_or_else(|e| e.into_inner()) = usage;
    }

    pub fn process_rss_bytes(&self) -> Option<u64> {
        if let Some(over) = *self
            .process_rss_override
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            return over;
        }
        read_process_rss_bytes()
    }

    /// Set a synthetic process RSS reading (primarily for deterministic SLO alert tests).
    pub fn set_process_rss_override(&self, rss: Option<Option<u64>>) {
        *self
            .process_rss_override
            .write()
            .unwrap_or_else(|e| e.into_inner()) = rss;
    }
}

/// Evaluate active SLO alerts from live disk capacity, process RSS, and latest janitor telemetry.
pub fn evaluate_alerts(
    spool_utilization_pct: f64,
    max_r2_bytes: u64,
    last_janitor_sweep: Option<&JanitorSnapshot>,
    process_rss_bytes: Option<u64>,
    rss_warn_bytes: u64,
) -> Vec<ServiceAlert> {
    let mut alerts = Vec::new();

    if spool_utilization_pct >= SPOOL_DISK_HIGH_THRESHOLD_PCT {
        let severity = if spool_utilization_pct >= SPOOL_DISK_CRITICAL_THRESHOLD_PCT {
            "critical"
        } else {
            "warning"
        };
        alerts.push(ServiceAlert {
            code: "spool_disk_high".into(),
            severity: severity.into(),
            message: format!(
                "spool filesystem utilization is {spool_utilization_pct:.2}% (>= {SPOOL_DISK_HIGH_THRESHOLD_PCT:.0}%)"
            ),
        });
    }

    if let Some(sweep) = last_janitor_sweep {
        if sweep.report.r2_bytes_after > max_r2_bytes {
            alerts.push(ServiceAlert {
                code: "r2_budget_exceeded".into(),
                severity: "critical".into(),
                message: format!(
                    "R2 storage usage ({} bytes) exceeds configured budget ({max_r2_bytes} bytes)",
                    sweep.report.r2_bytes_after
                ),
            });
        }
        if !sweep.report.warnings.is_empty() {
            alerts.push(ServiceAlert {
                code: "janitor_warnings".into(),
                severity: "warning".into(),
                message: format!(
                    "last janitor sweep reported {} warning(s): {}",
                    sweep.report.warnings.len(),
                    sweep.report.warnings.join("; ")
                ),
            });
        }
    }

    if rss_warn_bytes > 0 {
        if let Some(rss) = process_rss_bytes {
            if rss > rss_warn_bytes {
                alerts.push(ServiceAlert {
                    code: "process_rss_high".into(),
                    severity: "warning".into(),
                    message: format!(
                        "process RSS ({rss} bytes) exceeds warning threshold ({rss_warn_bytes} bytes)"
                    ),
                });
            }
        }
    }

    alerts
}

/// Evaluate active SLO alerts from live disk capacity and latest janitor sweep telemetry.
pub fn compute_service_alerts(
    spool_utilization_pct: f64,
    max_r2_bytes: u64,
    last_janitor_sweep: Option<&JanitorSnapshot>,
) -> Vec<ServiceAlert> {
    evaluate_alerts(
        spool_utilization_pct,
        max_r2_bytes,
        last_janitor_sweep,
        None,
        DEFAULT_RSS_WARN_BYTES,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statvfs_reports_nonzero_disk_capacity_for_tempdir() {
        let tmp = tempfile::TempDir::new().unwrap();
        let usage = statvfs_disk_usage(tmp.path());
        #[cfg(unix)]
        {
            assert!(usage.total_bytes > 0);
            assert!(usage.used_bytes <= usage.total_bytes);
            assert!((0.0..=100.0).contains(&usage.utilization_pct));
        }
    }

    #[test]
    fn slo_alerts_trigger_on_all_three_conditions() {
        let snap = JanitorSnapshot {
            completed_at_unix: 1_700_000_000,
            report: JanitorReport {
                r2_bytes_after: 10_000,
                warnings: vec!["head_object failed".into()],
                ..Default::default()
            },
        };
        let alerts = compute_service_alerts(82.5, 8_000, Some(&snap));
        let codes: Vec<&str> = alerts.iter().map(|a| a.code.as_str()).collect();
        assert_eq!(
            codes,
            vec!["spool_disk_high", "r2_budget_exceeded", "janitor_warnings"]
        );
        assert_eq!(alerts[0].severity, "warning");
        assert_eq!(alerts[1].severity, "critical");
        assert_eq!(alerts[2].severity, "warning");

        // Clean state emits zero alerts.
        let clean_snap = JanitorSnapshot {
            completed_at_unix: 1_700_000_100,
            report: JanitorReport {
                r2_bytes_after: 4_000,
                ..Default::default()
            },
        };
        assert!(compute_service_alerts(40.0, 8_000, Some(&clean_snap)).is_empty());
    }

    #[test]
    fn spool_only_sweep_preserves_prior_r2_bytes() {
        let stats = ServiceStats::new();
        stats.record_janitor_sweep(
            JanitorReport {
                r2_objects_scanned: 12,
                r2_bytes_before: 5000,
                r2_bytes_after: 4000,
                ..Default::default()
            },
            true,
        );
        stats.record_janitor_sweep(
            JanitorReport {
                spools_unlinked: 2,
                ..Default::default()
            },
            false,
        );
        let snap = stats.last_janitor_snapshot().unwrap();
        assert_eq!(snap.report.spools_unlinked, 2);
        assert_eq!(snap.report.r2_objects_scanned, 12);
        assert_eq!(snap.report.r2_bytes_after, 4000);
    }

    #[test]
    fn statm_parser_and_rss_alert_evaluation() {
        assert_eq!(
            parse_proc_statm_rss_bytes("12345 1024 512 10 0 800 0\n", 4096),
            Some(1024 * 4096)
        );
        assert_eq!(parse_proc_statm_rss_bytes("only_one_field", 4096), None);
        assert_eq!(parse_proc_statm_rss_bytes("100 200", 0), None);

        #[cfg(target_os = "linux")]
        {
            let rss = read_process_rss_bytes().expect("Linux /proc/self/statm readable");
            assert!(rss > 0);
        }

        let alerts = evaluate_alerts(
            10.0,
            10_000,
            None,
            Some(DEFAULT_RSS_WARN_BYTES + 1),
            DEFAULT_RSS_WARN_BYTES,
        );
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].code, "process_rss_high");
        assert_eq!(alerts[0].severity, "warning");

        let no_alerts = evaluate_alerts(
            10.0,
            10_000,
            None,
            Some(DEFAULT_RSS_WARN_BYTES),
            DEFAULT_RSS_WARN_BYTES,
        );
        assert!(no_alerts.is_empty());
    }
}
