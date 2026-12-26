use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::r2::{MultipartUploadInfo, ObjectHead, ObjectListItem, ObjectStore, StoreError};

#[derive(Debug, Clone)]
pub struct StoredObject {
    pub bytes: Vec<u8>,
    pub content_type: String,
    pub sha256: String,
    pub expires_at: DateTime<Utc>,
    pub last_modified: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct InMemoryMultipartState {
    pub info: MultipartUploadInfo,
    pub content_type: String,
    pub sha256: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub parts: BTreeMap<u32, (String, Vec<u8>)>,
}

/// Deterministic in-memory ObjectStore with optional fault injection & delay hooks
/// for adversarial testing of R2 commit retries, stream-through multipart, Committing->Ready races,
/// direct-to-R2 presigned multipart uploads, and janitor sweeps.
#[derive(Debug)]
pub struct InMemoryObjectStore {
    pub base_url: String,
    pub objects: Mutex<HashMap<String, StoredObject>>,
    pub multipart_uploads: Mutex<Vec<MultipartUploadInfo>>,
    pub active_multiparts: Mutex<HashMap<String, InMemoryMultipartState>>,
    pub fail_next_puts: AtomicUsize,
    pub fail_next_lists: AtomicUsize,
    pub fail_next_upload_parts: AtomicUsize,
    pub put_delay_ms: Mutex<u64>,
    pub upload_part_delay_ms: Mutex<u64>,
    pub list_delay_ms: Mutex<u64>,
    pub put_calls: AtomicUsize,
    pub create_multipart_calls: AtomicUsize,
    pub upload_part_calls: AtomicUsize,
    pub complete_multipart_calls: AtomicUsize,
    pub delete_calls: AtomicUsize,
    pub abort_multipart_calls: AtomicUsize,
    pub active_upload_parts: AtomicUsize,
    pub peak_concurrent_upload_parts: AtomicUsize,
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
            active_multiparts: Mutex::new(HashMap::new()),
            fail_next_puts: AtomicUsize::new(0),
            fail_next_lists: AtomicUsize::new(0),
            fail_next_upload_parts: AtomicUsize::new(0),
            put_delay_ms: Mutex::new(0),
            upload_part_delay_ms: Mutex::new(0),
            list_delay_ms: Mutex::new(0),
            put_calls: AtomicUsize::new(0),
            create_multipart_calls: AtomicUsize::new(0),
            upload_part_calls: AtomicUsize::new(0),
            complete_multipart_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            abort_multipart_calls: AtomicUsize::new(0),
            active_upload_parts: AtomicUsize::new(0),
            peak_concurrent_upload_parts: AtomicUsize::new(0),
        }
    }

    pub fn peak_concurrent_upload_parts(&self) -> usize {
        self.peak_concurrent_upload_parts.load(Ordering::SeqCst)
    }

    pub fn set_put_delay(&self, delay: Duration) {
        *self.put_delay_ms.lock().unwrap() = delay.as_millis() as u64;
    }

    pub fn set_upload_part_delay(&self, delay: Duration) {
        *self.upload_part_delay_ms.lock().unwrap() = delay.as_millis() as u64;
    }

    pub fn set_list_delay(&self, delay: Duration) {
        *self.list_delay_ms.lock().unwrap() = delay.as_millis() as u64;
    }

    pub fn set_fail_next_puts(&self, n: usize) {
        self.fail_next_puts.store(n, Ordering::SeqCst);
    }

    pub fn set_fail_next_upload_parts(&self, n: usize) {
        self.fail_next_upload_parts.store(n, Ordering::SeqCst);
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

    pub fn active_multipart_part_count(&self, key: &str) -> usize {
        self.active_multiparts
            .lock()
            .unwrap()
            .values()
            .filter(|m| m.info.key == key)
            .map(|m| m.parts.len())
            .sum()
    }

    pub fn active_multipart_count(&self) -> usize {
        self.active_multiparts.lock().unwrap().len()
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

    async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
        sha256: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, StoreError> {
        self.create_multipart_calls.fetch_add(1, Ordering::SeqCst);
        let upload_id = format!("mp-{}", Uuid::new_v4());
        let now = Utc::now();
        let info = MultipartUploadInfo {
            key: key.to_string(),
            upload_id: upload_id.clone(),
            initiated: now,
        };
        self.multipart_uploads.lock().unwrap().push(info.clone());
        self.active_multiparts.lock().unwrap().insert(
            upload_id.clone(),
            InMemoryMultipartState {
                info,
                content_type: content_type.to_string(),
                sha256: sha256.map(|s| s.to_string()),
                expires_at: expires_at.unwrap_or_else(|| now + chrono::Duration::hours(24)),
                parts: BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        data: Bytes,
    ) -> Result<String, StoreError> {
        self.upload_part_calls.fetch_add(1, Ordering::SeqCst);
        let in_flight = self.active_upload_parts.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_concurrent_upload_parts
            .fetch_max(in_flight, Ordering::SeqCst);
        struct ActiveGuard<'a>(&'a AtomicUsize);
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _active_guard = ActiveGuard(&self.active_upload_parts);
        let delay_ms = *self.upload_part_delay_ms.lock().unwrap();
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        loop {
            let cur = self.fail_next_upload_parts.load(Ordering::SeqCst);
            if cur == 0 {
                break;
            }
            if self
                .fail_next_upload_parts
                .compare_exchange_weak(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return Err(StoreError::S3Status {
                    status: 503,
                    body: "simulated transient R2 UploadPart 503".into(),
                });
            }
        }

        let mut h = Sha256::new();
        h.update(&data);
        let digest = hex::encode(h.finalize());
        let etag = format!("\"{}\"", &digest[..32]);

        let mut active = self.active_multiparts.lock().unwrap();
        let Some(mp) = active.get_mut(upload_id) else {
            return Err(StoreError::S3Status {
                status: 404,
                body: format!("NoSuchUpload: {upload_id}"),
            });
        };
        if mp.info.key != key {
            return Err(StoreError::S3Status {
                status: 404,
                body: format!("NoSuchUpload for key {key}"),
            });
        }
        mp.parts.insert(part_number, (etag.clone(), data.to_vec()));
        Ok(etag)
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        mut parts: Vec<(u32, String)>,
    ) -> Result<(), StoreError> {
        self.complete_multipart_calls.fetch_add(1, Ordering::SeqCst);
        let delay_ms = *self.put_delay_ms.lock().unwrap();
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        parts.sort_by_key(|(num, _)| *num);

        let mp = {
            let mut active = self.active_multiparts.lock().unwrap();
            let Some(mp) = active.get(upload_id) else {
                return Err(StoreError::S3Status {
                    status: 404,
                    body: format!("NoSuchUpload: {upload_id}"),
                });
            };
            if mp.info.key != key {
                return Err(StoreError::S3Status {
                    status: 404,
                    body: format!("NoSuchUpload for key {key}"),
                });
            }
            for (part_num, etag) in &parts {
                let Some((stored_etag, _)) = mp.parts.get(part_num) else {
                    return Err(StoreError::S3Status {
                        status: 400,
                        body: format!("InvalidPart: missing part {part_num}"),
                    });
                };
                if stored_etag.trim_matches('"') != etag.trim_matches('"') {
                    return Err(StoreError::S3Status {
                        status: 400,
                        body: format!(
                            "InvalidPart: ETag mismatch for part {part_num} (expected {stored_etag}, got {etag})"
                        ),
                    });
                }
            }
            active.remove(upload_id).expect("verified present")
        };

        self.multipart_uploads
            .lock()
            .unwrap()
            .retain(|u| !(u.key == key && u.upload_id == upload_id));

        let mut combined = Vec::new();
        for (part_num, _) in parts {
            if let Some((_, bytes)) = mp.parts.get(&part_num) {
                combined.extend_from_slice(bytes);
            }
        }

        let sha256 = mp.sha256.unwrap_or_else(|| {
            let mut h = Sha256::new();
            h.update(&combined);
            hex::encode(h.finalize())
        });

        self.objects.lock().unwrap().insert(
            key.to_string(),
            StoredObject {
                bytes: combined,
                content_type: mp.content_type,
                sha256,
                expires_at: mp.expires_at,
                last_modified: Utc::now(),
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
        let delay_ms = *self.list_delay_ms.lock().unwrap();
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        if self
            .fail_next_lists
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok()
        {
            return Err(StoreError::Injected("simulated LIST 503".into()));
        }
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
        self.active_multiparts.lock().unwrap().remove(upload_id);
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

    fn presign_upload_part_url(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        expires_in_secs: u64,
    ) -> Result<String, StoreError> {
        Ok(format!(
            "{}/{}?uploadId={upload_id}&partNumber={part_number}&presigned=1&expires={expires_in_secs}",
            self.base_url.trim_end_matches('/'),
            key.trim_start_matches('/')
        ))
    }
}

/// Convenience helper for wrapping an `InMemoryObjectStore` in `Arc`.
pub fn make_memory_store(base_url: impl Into<String>) -> Arc<InMemoryObjectStore> {
    Arc::new(InMemoryObjectStore::new(base_url))
}
