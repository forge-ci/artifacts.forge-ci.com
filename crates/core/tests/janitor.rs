//! Janitor lifetime rules (issue #25): real expiry before the fallback TTL, open presigned
//! redirects, pins re-checked before each delete, and visible metadata-read failures.

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use forge_artifacts_core::memory_store::InMemoryObjectStore;
use forge_artifacts_core::r2::{
    MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, R2Config, R2ObjectStore,
    StoreError,
};
use forge_artifacts_core::{run_janitor_sweep, ArtifactRegistry, JanitorConfig, RegistryConfig};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

const KEY: &str = "repo/run/a.tar";
const OTHER: &str = "repo/run/b.tar";

/// `InMemoryObjectStore` with a failing / counted HEAD and a one-shot upload that lands right
/// after the janitor has listed the bucket.
struct HookStore {
    inner: InMemoryObjectStore,
    fail_head: AtomicBool,
    head_calls: AtomicUsize,
    upload_after_list: AtomicBool,
    upload_on_delete: AtomicBool,
    /// Forget the re-uploaded entry again, as a concurrent spool sweep may.
    prune_after_upload: AtomicBool,
    hang_head: AtomicBool,
    hang_delete: AtomicBool,
    /// Run a budget pass while the URL is being signed.
    sweep_on_presign: AtomicBool,
    /// Register `KEY` afresh while the sweep waits for a multipart abort.
    register_on_abort: AtomicBool,
    hang_abort: AtomicBool,
    delete_calls: AtomicUsize,
    registry: OnceLock<Arc<ArtifactRegistry>>,
}

#[async_trait]
impl ObjectStore for HookStore {
    async fn put_file(
        &self,
        key: &str,
        path: &Path,
        size: u64,
        content_type: &str,
        sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.inner
            .put_file(key, path, size, content_type, sha256, expires_at)
            .await
    }
    async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
        sha256: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, StoreError> {
        self.inner
            .create_multipart_upload(key, content_type, sha256, expires_at)
            .await
    }
    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        number: u32,
        data: Bytes,
    ) -> Result<String, StoreError> {
        self.inner.upload_part(key, upload_id, number, data).await
    }
    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: Vec<(u32, String)>,
    ) -> Result<(), StoreError> {
        self.inner
            .complete_multipart_upload(key, upload_id, parts)
            .await
    }
    async fn head_object(&self, key: &str) -> Result<Option<ObjectHead>, StoreError> {
        self.head_calls.fetch_add(1, Ordering::SeqCst);
        if self.hang_head.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.fail_head.load(Ordering::SeqCst) || key.contains("broken") {
            return Err(StoreError::Injected("HEAD 503".into()));
        }
        self.inner.head_object(key).await
    }
    async fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        if key != KEY && self.upload_on_delete.swap(false, Ordering::SeqCst) {
            let registry = self.registry.get().unwrap();
            upload(registry, KEY, b"fresh").await;
            if self.prune_after_upload.load(Ordering::SeqCst) {
                registry.entries.write().await.remove(KEY);
            }
        }
        if self.hang_delete.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        if key.contains("stuck") {
            return Err(StoreError::Injected("DELETE 503".into()));
        }
        self.inner.delete_object(key).await
    }
    async fn list_objects(&self, prefix: Option<&str>) -> Result<Vec<ObjectListItem>, StoreError> {
        let listed = self.inner.list_objects(prefix).await?;
        if self.upload_after_list.swap(false, Ordering::SeqCst) {
            upload(self.registry.get().unwrap(), KEY, b"fresh").await;
        }
        Ok(listed)
    }
    async fn list_multipart_uploads(&self) -> Result<Vec<MultipartUploadInfo>, StoreError> {
        self.inner.list_multipart_uploads().await
    }
    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StoreError> {
        if self.hang_abort.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        if self.register_on_abort.swap(false, Ordering::SeqCst) {
            self.registry
                .get()
                .unwrap()
                .register(KEY, None, None, None, None)
                .await
                .unwrap();
        }
        self.inner.abort_multipart_upload(key, upload_id).await
    }
    fn presign_get_url(&self, key: &str, secs: u64) -> Result<String, StoreError> {
        if self.sweep_on_presign.swap(false, Ordering::SeqCst) {
            let registry = self.registry.get().unwrap();
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .unwrap()
                        .block_on(sweep(registry, 0));
                });
            });
        }
        self.inner.presign_get_url(key, secs)
    }
    fn presign_upload_part_url(
        &self,
        key: &str,
        upload_id: &str,
        number: u32,
        secs: u64,
    ) -> Result<String, StoreError> {
        self.inner
            .presign_upload_part_url(key, upload_id, number, secs)
    }
}

async fn upload(registry: &ArtifactRegistry, key: &str, bytes: &[u8]) {
    let (entry, mut file, guard) = registry
        .begin_upload(key, None, Some(bytes.len() as u64), None, None, None)
        .await
        .unwrap();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    file.write_all(bytes).await.unwrap();
    entry.state.lock().unwrap().written_bytes = bytes.len() as u64;
    registry
        .finish_upload(&entry, file, hasher, guard)
        .await
        .unwrap();
}

async fn setup() -> (Arc<ArtifactRegistry>, Arc<HookStore>, tempfile::TempDir) {
    setup_with(|_| {}).await
}

async fn setup_with(
    configure: impl FnOnce(&mut RegistryConfig),
) -> (Arc<ArtifactRegistry>, Arc<HookStore>, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(HookStore {
        inner: InMemoryObjectStore::default(),
        fail_head: AtomicBool::new(false),
        head_calls: AtomicUsize::new(0),
        upload_after_list: AtomicBool::new(false),
        upload_on_delete: AtomicBool::new(false),
        prune_after_upload: AtomicBool::new(false),
        hang_head: AtomicBool::new(false),
        hang_delete: AtomicBool::new(false),
        sweep_on_presign: AtomicBool::new(false),
        register_on_abort: AtomicBool::new(false),
        hang_abort: AtomicBool::new(false),
        delete_calls: AtomicUsize::new(0),
        registry: OnceLock::new(),
    });
    let mut config = RegistryConfig {
        spool_dir: dir.path().to_path_buf(),
        ..Default::default()
    };
    configure(&mut config);
    let registry = Arc::new(ArtifactRegistry::new(config, store.clone()).await.unwrap());
    let _ = store.registry.set(registry.clone());
    (registry, store, dir)
}

/// Seed an R2 object with no in-memory entry.
fn seed(store: &HookStore, key: &str, age_hours: i64, expires_in_hours: i64) {
    let now = Utc::now();
    store.inner.insert_raw(
        key,
        vec![7; 100],
        "0".repeat(64),
        now - Duration::hours(age_hours),
        now + Duration::hours(expires_in_hours),
    );
}

async fn sweep(registry: &ArtifactRegistry, max_r2_bytes: u64) {
    let jcfg = JanitorConfig {
        max_r2_bytes,
        ..Default::default()
    };
    run_janitor_sweep(registry, &jcfg, false, true)
        .await
        .unwrap();
}

#[tokio::test]
async fn unexpired_long_ttl_artifact_survives_past_the_fallback_ttl() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 25, 47);
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_some());
}

#[tokio::test]
async fn failed_metadata_read_keeps_the_object() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 25, 47);
    store.fail_head.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_some());
}

#[tokio::test]
async fn unreadable_object_stays_reported_after_a_spool_sweep() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 25, 47);
    store.fail_head.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    run_janitor_sweep(&registry, &JanitorConfig::default(), false, false)
        .await
        .unwrap();
    let snap = registry.stats.last_janitor_snapshot().unwrap();
    assert!(snap.report.warnings.iter().any(|w| w.contains(KEY)));
}

#[tokio::test]
async fn open_download_redirect_is_not_evicted_for_budget() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    seed(&store, OTHER, 1, 23);
    registry.resolve_download(KEY, None).await.unwrap();
    sweep(&registry, 100).await;
    assert!(
        store.inner.get_bytes(KEY).is_some(),
        "redirected key evicted"
    );
    assert!(
        store.inner.get_bytes(OTHER).is_none(),
        "budget not enforced"
    );
}

#[tokio::test]
async fn open_lease_redirect_is_not_evicted_for_budget() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    registry.acquire_lease_reservation(KEY).await.unwrap();
    sweep(&registry, 0).await;
    assert!(store.inner.get_bytes(KEY).is_some());
}

#[tokio::test]
async fn key_uploaded_again_during_the_pass_is_not_expired() {
    let (registry, store, _dir) = setup().await;
    // OTHER is older, so it is deleted first; KEY is uploaded again while that runs.
    seed(&store, OTHER, 40, -16);
    seed(&store, KEY, 30, -6);
    store.upload_on_delete.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    assert_eq!(store.inner.get_bytes(KEY).as_deref(), Some(&b"fresh"[..]));
    assert!(registry.entries.read().await.contains_key(KEY));
}

#[tokio::test]
async fn key_uploaded_again_during_the_pass_is_not_evicted_for_budget() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    store.upload_after_list.store(true, Ordering::SeqCst);
    sweep(&registry, 0).await;
    assert_eq!(store.inner.get_bytes(KEY).as_deref(), Some(&b"fresh"[..]));
}

#[tokio::test]
async fn stored_expiry_is_read_once_per_object_version() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 25, 47);
    sweep(&registry, u64::MAX).await;
    sweep(&registry, u64::MAX).await;
    assert_eq!(store.head_calls.load(Ordering::SeqCst), 1);
    // Replaced object: the cached expiry is not reused.
    seed(&store, KEY, 26, -1);
    sweep(&registry, u64::MAX).await;
    assert_eq!(store.head_calls.load(Ordering::SeqCst), 2);
    assert!(store.inner.get_bytes(KEY).is_none());
}

#[tokio::test]
async fn past_the_ttl_ceiling_an_object_is_deleted_without_a_metadata_read() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 74, -2);
    store.fail_head.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_none());
    assert_eq!(store.head_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn unreadable_objects_are_counted() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 25, 47);
    store.fail_head.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    let report = registry.stats.last_janitor_snapshot().unwrap().report;
    assert_eq!(report.r2_metadata_unreadable, 1);
    assert_eq!(report.r2_metadata_unreadable_bytes, 100);
}

#[tokio::test]
async fn budget_eviction_waits_out_the_restart_grace() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    let jcfg = JanitorConfig {
        max_r2_bytes: 0,
        restart_grace: std::time::Duration::from_secs(900),
        ..Default::default()
    };
    let report = run_janitor_sweep(&registry, &jcfg, false, true)
        .await
        .unwrap();
    assert!(store.inner.get_bytes(KEY).is_some());
    assert!(report.r2_budget_deferred);
    assert_eq!(report.r2_bytes_after, 100);
}

#[tokio::test]
async fn expired_object_with_an_open_redirect_is_kept() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    registry.resolve_download(KEY, None).await.unwrap();
    // The artifact's lifetime ends while the URL is still valid.
    registry.entries.write().await.remove(KEY);
    seed(&store, KEY, 3, -1);
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn redirect_is_recorded_before_the_url_is_signed() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 2, 22);
    store.sweep_on_presign.store(true, Ordering::SeqCst);
    registry.resolve_download(KEY, None).await.unwrap();
    assert!(store.inner.get_bytes(KEY).is_some(), "resolve");
    store.sweep_on_presign.store(true, Ordering::SeqCst);
    seed(&store, OTHER, 2, 22);
    registry.acquire_lease_reservation(OTHER).await.unwrap();
    assert!(store.inner.get_bytes(OTHER).is_some(), "lease");
}

#[tokio::test(start_paused = true)]
async fn hanging_metadata_reads_stop_and_budget_eviction_still_runs() {
    let (registry, store, _dir) = setup().await;
    for i in 0..10 {
        seed(&store, &format!("repo/run/{i}.tar"), 2, 22);
    }
    store.hang_head.store(true, Ordering::SeqCst);
    tokio::time::timeout(std::time::Duration::from_secs(60), sweep(&registry, 0))
        .await
        .expect("pass is stuck on metadata reads");
    assert_eq!(store.head_calls.load(Ordering::SeqCst), 3);
    assert!(store.inner.is_empty(), "budget not enforced");
}

#[tokio::test(start_paused = true)]
async fn hanging_delete_is_timed_out() {
    let (registry, store, _dir) = setup().await;
    seed(&store, KEY, 80, -8);
    store.hang_delete.store(true, Ordering::SeqCst);
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        sweep(&registry, u64::MAX),
    )
    .await
    .expect("pass is stuck on DELETE");
}

#[tokio::test]
async fn unreadable_objects_do_not_starve_later_metadata_reads() {
    let (registry, store, _dir) = setup().await;
    for i in 0..5 {
        seed(&store, &format!("repo/run/broken-{i}.tar"), 30, 40);
    }
    seed(&store, KEY, 2, -1);
    sweep(&registry, u64::MAX).await;
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_none());
}

#[tokio::test]
async fn upload_during_the_pass_survives_even_if_its_entry_is_pruned() {
    let (registry, store, _dir) = setup().await;
    seed(&store, OTHER, 40, -16);
    seed(&store, KEY, 30, 10);
    store.upload_on_delete.store(true, Ordering::SeqCst);
    store.prune_after_upload.store(true, Ordering::SeqCst);
    sweep(&registry, 0).await;
    assert_eq!(store.inner.get_bytes(KEY).as_deref(), Some(&b"fresh"[..]));
}

/// A direct-to-R2 session the next spool sweep will fail, aborting its multipart upload.
async fn stalled_direct_upload() -> (Arc<ArtifactRegistry>, Arc<HookStore>, tempfile::TempDir) {
    let (registry, store, dir) = setup_with(|cfg| {
        cfg.direct_r2_min_bytes = 1;
        cfg.direct_r2_session_timeout = std::time::Duration::ZERO;
    })
    .await;
    let request = serde_json::from_value(serde_json::json!({ "size_bytes": 100 })).unwrap();
    registry
        .init_direct_r2_upload(OTHER, request)
        .await
        .unwrap();
    (registry, store, dir)
}

async fn spool_sweep(registry: &ArtifactRegistry) {
    let jcfg = JanitorConfig {
        failed_metadata_retention: std::time::Duration::ZERO,
        ..Default::default()
    };
    run_janitor_sweep(registry, &jcfg, false, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn upload_that_replaces_a_key_during_the_sweep_keeps_its_entry() {
    let (registry, store, _dir) = stalled_direct_upload().await;
    let old = registry
        .register(KEY, None, None, None, None)
        .await
        .unwrap();
    old.mark_failed("test");
    store.register_on_abort.store(true, Ordering::SeqCst);
    spool_sweep(&registry).await;
    assert!(registry.entries.read().await.contains_key(KEY));
}

#[tokio::test(start_paused = true)]
async fn hanging_multipart_abort_does_not_hold_up_the_spool_sweep() {
    let (registry, store, _dir) = stalled_direct_upload().await;
    store.hang_abort.store(true, Ordering::SeqCst);
    tokio::time::timeout(std::time::Duration::from_secs(60), spool_sweep(&registry))
        .await
        .expect("spool sweep is stuck on the abort");
}

#[tokio::test]
async fn delete_stops_after_three_failures_in_a_row() {
    let (registry, store, _dir) = setup().await;
    for i in 0..6 {
        seed(&store, &format!("repo/run/stuck-{i}.tar"), 80, -8);
    }
    sweep(&registry, u64::MAX).await;
    assert_eq!(store.delete_calls.load(Ordering::SeqCst), 3);
    sweep(&registry, 0).await;
    assert_eq!(store.delete_calls.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn undeletable_objects_do_not_block_other_deletes() {
    let (registry, store, _dir) = setup().await;
    for i in 0..4 {
        seed(&store, &format!("repo/run/stuck-{i}.tar"), 80, -8);
    }
    seed(&store, KEY, 79, -7);
    sweep(&registry, u64::MAX).await;
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_none());
}

#[tokio::test]
async fn keys_that_failed_before_are_rotated() {
    let (registry, store, _dir) = setup().await;
    for i in 0..3 {
        seed(&store, &format!("repo/run/broken-{i}.tar"), 40, 30);
    }
    seed(&store, KEY, 30, -1);
    // An outage long enough that KEY has failed once too.
    store.fail_head.store(true, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    sweep(&registry, u64::MAX).await;
    store.fail_head.store(false, Ordering::SeqCst);
    sweep(&registry, u64::MAX).await;
    assert!(store.inner.get_bytes(KEY).is_none());
}

#[tokio::test]
async fn recently_expired_objects_wait_out_one_url_lifetime() {
    let (registry, store, _dir) = setup().await;
    let now = Utc::now();
    for (key, expired_secs_ago) in [(KEY, 60), (OTHER, 1000)] {
        store.inner.insert_raw(
            key,
            vec![7; 100],
            "0".repeat(64),
            now - Duration::hours(2),
            now - Duration::seconds(expired_secs_ago),
        );
    }
    let jcfg = JanitorConfig {
        restart_grace: std::time::Duration::from_secs(900),
        ..Default::default()
    };
    run_janitor_sweep(&registry, &jcfg, false, true)
        .await
        .unwrap();
    assert!(
        store.inner.get_bytes(KEY).is_some(),
        "URL may still be open"
    );
    assert!(store.inner.get_bytes(OTHER).is_none());
}

#[tokio::test]
async fn hanging_list_page_is_timed_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let silent = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            held.push(listener.accept().await.unwrap());
        }
    });
    let store = R2ObjectStore::new(R2Config {
        endpoint: format!("http://{addr}"),
        bucket: "b".into(),
        access_key_id: "a".into(),
        secret_access_key: "s".into(),
        region: "auto".into(),
    })
    .unwrap()
    .with_list_page_timeout(std::time::Duration::from_millis(200));
    let limit = std::time::Duration::from_secs(5);
    let objects = tokio::time::timeout(limit, store.list_objects(None)).await;
    assert!(objects.expect("LIST objects is stuck").is_err());
    let uploads = tokio::time::timeout(limit, store.list_multipart_uploads()).await;
    assert!(uploads.expect("LIST uploads is stuck").is_err());
    silent.abort();
}
