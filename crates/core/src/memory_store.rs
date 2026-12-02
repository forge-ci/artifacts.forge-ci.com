use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::r2::{MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, StoreError};

#[derive(Debug, Clone)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub sha256: String,
    pub expires_at: DateTime<Utc>,
    pub last_modified: DateTime<Utc>,
}

/// Deterministic in-memory ObjectStore with optional fault injection & delay hooks
/// for adversarial testing of R2 commit retries, Committing->Ready races, and janitor sweeps.
#[derive(Debug)]
pub struct InMemoryObjectStore {
    pub base_url: String,
    pub objects: Mutex<HashMap<String, StoredObject>>,
    pub multipart_uploads: Mutex<Vec<MultipartUploadInfo>>,
    pub fail_next_puts: AtomicUsize,
    pub put_delay_ms: Mutex<u64>,
    pub put_calls: AtomicUsize,
    pub delete_calls: AtomicUsize,
    pub abort_multipart_calls: AtomicUsize,
}

impl Default for InMemoryObjectStore {
    fn default() -> Self {
        Self::new("https://r2.test.local/forge-ci-artifacts")
    }
}

impl InMemoryObjectStore {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            objects: Mutex::new(HashMap::new()),
            multipart_uploads: Mutex::new(Vec::new()),
            fail_next_puts: AtomicUsize::new(0),
            put_delay_ms: Mutex::new(0),
            put_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            abort_multipart_calls: AtomicUsize::new(0),
        }
    }

    pub fn set_put_delay(&self, delay: Duration) {
        *self.put_delay_ms.lock().unwrap() = delay.as_millis() as u64;
    }

    pub fn set_fail_next_puts(&self, n: usize) {
        self.fail_next_puts.store(n, Ordering::SeqCst);
    }

    pub fn insert_raw(
        &self,
        key: impl Into<String>,
        bytes: Vec<u8>,
        sha256: impl Into<String>,
        last_modified: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) {
        self.objects.lock().unwrap().insert(
            key.into(),
            StoredObject {
                bytes,
                content_type: "application/octet-stream".into(),
                sha256: sha256.into(),
                expires_at,
                last_modified,
            },
        );
    }

    pub fn insert_orphan_multipart(&self, info: MultipartUploadInfo) {
        self.multipart_uploads.lock().unwrap().push(info);
    }

    pub fn get_bytes(&self, key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .map(|o| o.bytes.clone())
    }

    pub fn len(&self) -> usize {
        self.objects.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl ObjectStore for InMemoryObjectStore {
    async fn put_file(
        &self,
        key: &str,
        file_path: &Path,
        _size_bytes: u64,
        content_type: &str,
        sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        let delay_ms = *self.put_delay_ms.lock().unwrap();
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        loop {
            let cur = self.fail_next_puts.load(Ordering::SeqCst);
            if cur == 0 {
                break;
            }
            if self
                .fail_next_puts
                .compare_exchange_weak(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Err(StoreError::Injected("simulated transient R2 503".into()));
            }
        }

        let bytes = tokio::fs::read(file_path).await?;
        let now = Utc::now();
        self.objects.lock().unwrap().insert(
            key.to_string(),
            StoredObject {
                bytes,
                content_type: content_type.to_string(),
                sha256: sha256.to_string(),
                expires_at,
                last_modified: now,
            },
        );
        Ok(())
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectHead>, StoreError> {
        let map = self.objects.lock().unwrap();
        Ok(map.get(key).map(|o| ObjectHead {
            key: key.to_string(),
            size_bytes: o.bytes.len() as u64,
            content_type: Some(o.content_type.clone()),
            sha256: Some(o.sha256.clone()),
            expires_at: Some(o.expires_at),
            last_modified: Some(o.last_modified),
        }))
    }

    async fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }

    async fn list_objects(&self, prefix: Option<&str>) -> Result<Vec<ObjectListItem>, StoreError> {
        let map = self.objects.lock().unwrap();
        let mut out = Vec::new();
        for (k, o) in map.iter() {
            if let Some(p) = prefix {
                if !k.starts_with(p) {
                    continue;
                }
            }
            out.push(ObjectListItem {
                key: k.clone(),
                size_bytes: o.bytes.len() as u64,
                last_modified: o.last_modified,
            });
        }
        Ok(out)
    }

    async fn list_multipart_uploads(&self) -> Result<Vec<MultipartUploadInfo>, StoreError> {
        Ok(self.multipart_uploads.lock().unwrap().clone())
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StoreError> {
        self.abort_multipart_calls.fetch_add(1, Ordering::SeqCst);
        self.multipart_uploads
            .lock()
            .unwrap()
            .retain(|u| !(u.key == key && u.upload_id == upload_id));
        Ok(())
    }

    fn presign_get_url(&self, key: &str, expires_in_secs: u64) -> Result<String, StoreError> {
        Ok(format!(
            "{}/{}?presigned=1&expires={expires_in_secs}",
            self.base_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        ))
    }
}

/// Convenience helper for wrapping an `InMemoryObjectStore` in `Arc`.
pub fn make_memory_store(base_url: impl Into<String>) -> Arc<InMemoryObjectStore> {
    Arc::new(InMemoryObjectStore::new(base_url))
}
