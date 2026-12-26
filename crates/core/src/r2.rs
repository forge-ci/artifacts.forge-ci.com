use std::path::Path;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::File;
use tokio::io::AsyncReadExt;
use tracing::{debug, warn};

type HmacSha256 = Hmac<Sha256>;

/// S3 multipart upload threshold & part size (8 MiB — >= S3's 5 MiB minimum part size).
pub const MULTIPART_PART_SIZE: usize = 8 * 1024 * 1024;

/// Safety cap on S3 `ListMultipartUploads` pagination pages per sweep.
const MAX_LIST_MULTIPART_PAGES: usize = 100;

/// Default deadline for one page of a `LIST` call.
const LIST_PAGE_TIMEOUT: Duration = Duration::from_secs(60);

/// AWS SigV4 unreserved characters: A-Z a-z 0-9 - _ . ~
const AWS_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Same as AWS_ENCODE_SET but preserves `/` for canonical URI paths.
const AWS_PATH_ENCODE_SET: &AsciiSet = &AWS_ENCODE_SET.remove(b'/');

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("HTTP/network error: {0}")]
    Http(String),
    #[error("S3/R2 returned HTTP {status}: {body}")]
    S3Status { status: u16, body: String },
    #[error("XML parse error: {0}")]
    Xml(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("injected fault: {0}")]
    Injected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectHead {
    pub key: String,
    pub size_bytes: u64,
    pub content_type: Option<String>,
    pub sha256: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub last_modified: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectListItem {
    pub key: String,
    pub size_bytes: u64,
    pub last_modified: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MultipartUploadInfo {
    pub key: String,
    pub upload_id: String,
    pub initiated: DateTime<Utc>,
}

#[async_trait]
pub trait ObjectStore: Send + Sync {
    async fn put_file(
        &self,
        key: &str,
        file_path: &Path,
        size_bytes: u64,
        content_type: &str,
        sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
        sha256: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, StoreError>;

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        data: Bytes,
    ) -> Result<String, StoreError>;

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: Vec<(u32, String)>,
    ) -> Result<(), StoreError>;

    async fn head_object(&self, key: &str) -> Result<Option<ObjectHead>, StoreError>;

    async fn delete_object(&self, key: &str) -> Result<(), StoreError>;

    async fn list_objects(&self, prefix: Option<&str>) -> Result<Vec<ObjectListItem>, StoreError>;

    async fn list_multipart_uploads(&self) -> Result<Vec<MultipartUploadInfo>, StoreError>;

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StoreError>;

    fn presign_get_url(&self, key: &str, expires_in_secs: u64) -> Result<String, StoreError>;

    fn presign_upload_part_url(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        expires_in_secs: u64,
    ) -> Result<String, StoreError>;
}

#[derive(Debug, Clone)]
pub struct R2Config {
    /// e.g. `https://<account_id>.r2.cloudflarestorage.com`
    pub endpoint: String,
    /// e.g. `forge-ci-artifacts`
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Cloudflare R2 uses `"auto"`.
    pub region: String,
}

pub struct R2ObjectStore {
    cfg: R2Config,
    host: String,
    http: Client,
    list_page_timeout: Duration,
}

impl R2ObjectStore {
    pub fn new(cfg: R2Config) -> Result<Self, StoreError> {
        let endpoint = cfg.endpoint.trim_end_matches('/').to_string();
        let host = endpoint
            .strip_prefix("https://")
            .or_else(|| endpoint.strip_prefix("http://"))
            .ok_or_else(|| StoreError::Config(format!("invalid R2 endpoint URL: {endpoint}")))?
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        if host.is_empty() || cfg.bucket.is_empty() {
            return Err(StoreError::Config("empty R2 host or bucket".into()));
        }
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(600))
            .build()
            .map_err(|e| StoreError::Http(e.to_string()))?;
        Ok(Self {
            cfg: R2Config { endpoint, ..cfg },
            host,
            http,
            list_page_timeout: LIST_PAGE_TIMEOUT,
        })
    }

    /// Deadline for one page of a `LIST` call.
    pub fn with_list_page_timeout(mut self, limit: Duration) -> Self {
        self.list_page_timeout = limit;
        self
    }

    /// Fetch one `LIST` page: status and body, within the page deadline.
    async fn list_page(
        &self,
        uri: &str,
        query: &[(String, String)],
    ) -> Result<(u16, String), StoreError> {
        let page = async {
            let resp = self
                .send_signed(reqwest::Method::GET, uri, query, &[], Vec::new())
                .await?;
            let status = resp.status().as_u16();
            let body = resp
                .text()
                .await
                .map_err(|e| StoreError::Http(e.to_string()))?;
            Ok::<_, StoreError>((status, body))
        };
        tokio::time::timeout(self.list_page_timeout, page)
            .await
            .map_err(|_| {
                StoreError::Http(format!(
                    "LIST page: no reply in {:?}",
                    self.list_page_timeout
                ))
            })?
    }

    fn canonical_uri(&self, key: Option<&str>) -> String {
        match key {
            Some(k) => {
                let encoded = utf8_percent_encode(k.trim_start_matches('/'), AWS_PATH_ENCODE_SET);
                format!("/{}/{encoded}", self.cfg.bucket)
            }
            None => format!("/{}", self.cfg.bucket),
        }
    }

    fn build_url(&self, canonical_uri: &str, query: &[(String, String)]) -> String {
        if query.is_empty() {
            format!("{}{}", self.cfg.endpoint, canonical_uri)
        } else {
            let qs = canonical_query_string(query);
            format!("{}{}?{}", self.cfg.endpoint, canonical_uri, qs)
        }
    }

    fn sign_headers(
        &self,
        method: &str,
        canonical_uri: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        payload_hash: &str,
        now: DateTime<Utc>,
    ) -> Vec<(String, String)> {
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), self.host.clone()),
            ("x-amz-content-sha256".into(), payload_hash.to_string()),
            ("x-amz-date".into(), amz_date.clone()),
        ];
        for (k, v) in extra_headers {
            headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
        }
        headers.sort_by(|a, b| a.0.cmp(&b.0));

        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers: String = headers
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let canonical_qs = canonical_query_string(query);

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let canonical_req_hash = sha256_hex(canonical_request.as_bytes());
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");

        let signing_key = derive_signing_key(
            &self.cfg.secret_access_key,
            &date_stamp,
            &self.cfg.region,
            "s3",
        );
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.cfg.access_key_id
        );

        let mut out: Vec<(String, String)> =
            headers.into_iter().filter(|(k, _)| k != "host").collect();
        out.push(("authorization".into(), authorization));
        out
    }

    async fn send_signed(
        &self,
        method: reqwest::Method,
        canonical_uri: &str,
        query: &[(String, String)],
        extra_headers: &[(String, String)],
        body: impl Into<Bytes>,
    ) -> Result<reqwest::Response, StoreError> {
        let body: Bytes = body.into();
        let payload_hash = if body.len() >= 256 * 1024 {
            let body_for_hash = body.clone();
            tokio::task::spawn_blocking(move || sha256_hex(&body_for_hash))
                .await
                .map_err(|e| StoreError::Http(format!("payload hash task failed: {e}")))?
        } else {
            sha256_hex(&body)
        };
        let url = self.build_url(canonical_uri, query);
        let signed = self.sign_headers(
            method.as_str(),
            canonical_uri,
            query,
            extra_headers,
            &payload_hash,
            Utc::now(),
        );
        let mut req = self.http.request(method, &url).body(body);
        for (k, v) in signed {
            req = req.header(&k, &v);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Http(e.to_string()))?;
        Ok(resp)
    }

    async fn put_file_multipart(
        &self,
        key: &str,
        file_path: &Path,
        content_type: &str,
        sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let upload_id = self
            .create_multipart_upload(key, content_type, Some(sha256), Some(expires_at))
            .await?;

        let result: Result<Vec<(u32, String)>, StoreError> = async {
            let mut file = File::open(file_path).await?;
            let mut parts = Vec::new();
            let mut part_num = 1u32;
            loop {
                let mut buf = vec![0u8; MULTIPART_PART_SIZE];
                let n = read_full_chunk(&mut file, &mut buf).await?;
                if n == 0 {
                    break;
                }
                buf.truncate(n);
                let etag = self
                    .upload_part(key, &upload_id, part_num, Bytes::from(buf))
                    .await?;
                parts.push((part_num, etag));
                part_num += 1;
            }
            Ok(parts)
        }
        .await;

        let parts = match result {
            Ok(p) => p,
            Err(err) => {
                warn!(key, upload_id = %upload_id, "aborting failed R2 multipart upload");
                let _ = self.abort_multipart_upload(key, &upload_id).await;
                return Err(err);
            }
        };

        if let Err(err) = self.complete_multipart_upload(key, &upload_id, parts).await {
            let _ = self.abort_multipart_upload(key, &upload_id).await;
            return Err(err);
        }
        Ok(())
    }

    fn presign_url(
        &self,
        method: &str,
        key: &str,
        extra_query: &[(String, String)],
        expires_in_secs: u64,
    ) -> Result<String, StoreError> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let canonical_uri = self.canonical_uri(Some(key));
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.cfg.region);
        let credential = format!("{}/{credential_scope}", self.cfg.access_key_id);
        let expires = expires_in_secs.clamp(60, 7 * 24 * 3600);

        let mut query = Vec::with_capacity(extra_query.len() + 6);
        query.extend_from_slice(extra_query);
        query.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
        query.push(("X-Amz-Credential".into(), credential));
        query.push(("X-Amz-Date".into(), amz_date.clone()));
        query.push(("X-Amz-Expires".into(), expires.to_string()));
        query.push(("X-Amz-SignedHeaders".into(), "host".into()));

        let canonical_qs = canonical_query_string(&query);
        let canonical_headers = format!("host:{}\n", self.host);
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_qs}\n{canonical_headers}\nhost\nUNSIGNED-PAYLOAD"
        );
        let canonical_req_hash = sha256_hex(canonical_request.as_bytes());
        let string_to_sign =
            format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_req_hash}");
        let signing_key = derive_signing_key(
            &self.cfg.secret_access_key,
            &date_stamp,
            &self.cfg.region,
            "s3",
        );
        let signature = hex::encode(hmac_sha256(&signing_key, string_to_sign.as_bytes()));

        query.push(("X-Amz-Signature".into(), signature));
        Ok(self.build_url(&canonical_uri, &query))
    }

    async fn list_multipart_uploads_with_max_pages(
        &self,
        max_pages: usize,
    ) -> Result<Vec<MultipartUploadInfo>, StoreError> {
        let uri = self.canonical_uri(None);
        let mut all = Vec::new();
        let mut key_marker: Option<String> = None;
        let mut upload_id_marker: Option<String> = None;
        let page_limit = max_pages.max(1);

        for page_idx in 0..page_limit {
            let mut query = vec![("uploads".into(), "".into())];
            if let Some(ref km) = key_marker {
                query.push(("key-marker".into(), km.clone()));
            }
            if let Some(ref um) = upload_id_marker {
                query.push(("upload-id-marker".into(), um.clone()));
            }
            let (status, body) = self.list_page(&uri, &query).await?;
            if !(200..300).contains(&status) {
                return Err(StoreError::S3Status { status, body });
            }
            let mut page = parse_list_multipart_uploads(&body)?;
            all.append(&mut page.uploads);
            match (page.next_key_marker, page.next_upload_id_marker) {
                (Some(next_km), next_um) => {
                    if key_marker.as_deref() == Some(next_km.as_str())
                        && upload_id_marker == next_um
                    {
                        warn!(
                            key_marker = %next_km,
                            "ListMultipartUploads pagination markers did not advance; stopping"
                        );
                        break;
                    }
                    if page_idx + 1 == page_limit {
                        warn!(
                            max_pages = page_limit,
                            uploads = all.len(),
                            "ListMultipartUploads reached safety page cap; truncating sweep"
                        );
                        break;
                    }
                    key_marker = Some(next_km);
                    upload_id_marker = next_um;
                }
                (None, _) => break,
            }
        }
        Ok(all)
    }
}

#[async_trait]
impl ObjectStore for R2ObjectStore {
    async fn put_file(
        &self,
        key: &str,
        file_path: &Path,
        size_bytes: u64,
        content_type: &str,
        sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        if size_bytes as usize > MULTIPART_PART_SIZE {
            return self
                .put_file_multipart(key, file_path, content_type, sha256, expires_at)
                .await;
        }
        let body = tokio::fs::read(file_path).await?;
        let uri = self.canonical_uri(Some(key));
        let extra = vec![
            ("content-type".into(), content_type.to_string()),
            ("x-amz-meta-sha256".into(), sha256.to_string()),
            ("x-amz-meta-expires-at".into(), expires_at.to_rfc3339()),
        ];
        let resp = self
            .send_signed(reqwest::Method::PUT, &uri, &[], &extra, body)
            .await?;
        let status = resp.status().as_u16();
        if !(200..300).contains(&status) {
            let text = resp.text().await.unwrap_or_default();
            return Err(StoreError::S3Status { status, body: text });
        }
        Ok(())
    }

    async fn create_multipart_upload(
        &self,
        key: &str,
        content_type: &str,
        sha256: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<String, StoreError> {
        let uri = self.canonical_uri(Some(key));
        let init_query = vec![("uploads".into(), "".into())];
        let mut meta_headers = vec![("content-type".into(), content_type.to_string())];
        if let Some(sha) = sha256 {
            meta_headers.push(("x-amz-meta-sha256".into(), sha.to_string()));
        }
        if let Some(exp) = expires_at {
            meta_headers.push(("x-amz-meta-expires-at".into(), exp.to_rfc3339()));
        }

        let resp = self
            .send_signed(
                reqwest::Method::POST,
                &uri,
                &init_query,
                &meta_headers,
                Bytes::new(),
            )
            .await?;
        let status = resp.status().as_u16();
        let body = resp
            .text()
            .await
            .map_err(|e| StoreError::Http(e.to_string()))?;
        if !(200..300).contains(&status) {
            return Err(StoreError::S3Status { status, body });
        }
        let upload_id = parse_xml_tag(&body, "UploadId")
            .ok_or_else(|| StoreError::Xml(format!("missing UploadId in: {body}")))?;
        debug!(key, upload_id = %upload_id, "started R2 multipart upload");
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        data: Bytes,
    ) -> Result<String, StoreError> {
        let uri = self.canonical_uri(Some(key));
        let part_query = vec![
            ("partNumber".into(), part_number.to_string()),
            ("uploadId".into(), upload_id.to_string()),
        ];
        let presp = self
            .send_signed(reqwest::Method::PUT, &uri, &part_query, &[], data)
            .await?;
        let pstatus = presp.status().as_u16();
        let etag = presp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let pbody = presp
            .text()
            .await
            .map_err(|e| StoreError::Http(e.to_string()))?;
        if !(200..300).contains(&pstatus) {
            return Err(StoreError::S3Status {
                status: pstatus,
                body: pbody,
            });
        }
        etag.ok_or_else(|| StoreError::Xml("missing ETag header".into()))
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        mut parts: Vec<(u32, String)>,
    ) -> Result<(), StoreError> {
        parts.sort_by_key(|(num, _)| *num);
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (num, etag) in parts {
            let clean_etag = etag
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            xml.push_str(&format!(
                "<Part><PartNumber>{num}</PartNumber><ETag>{clean_etag}</ETag></Part>"
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");

        let uri = self.canonical_uri(Some(key));
        let complete_query = vec![("uploadId".into(), upload_id.to_string())];
        let cresp = self
            .send_signed(
                reqwest::Method::POST,
                &uri,
                &complete_query,
                &[("content-type".into(), "application/xml".into())],
                xml.into_bytes(),
            )
            .await?;
        let cstatus = cresp.status().as_u16();
        let cbody = cresp
            .text()
            .await
            .map_err(|e| StoreError::Http(e.to_string()))?;
        if !(200..300).contains(&cstatus) {
            return Err(StoreError::S3Status {
                status: cstatus,
                body: cbody,
            });
        }
        Ok(())
    }

    async fn head_object(&self, key: &str) -> Result<Option<ObjectHead>, StoreError> {
        let uri = self.canonical_uri(Some(key));
        let resp = self
            .send_signed(reqwest::Method::HEAD, &uri, &[], &[], Vec::new())
            .await?;
        let status = resp.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&status) {
            let text = resp.text().await.unwrap_or_default();
            return Err(StoreError::S3Status { status, body: text });
        }
        let headers = resp.headers();
        let size_bytes = headers
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let content_type = headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let sha256 = headers
            .get("x-amz-meta-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let expires_at = headers
            .get("x-amz-meta-expires-at")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&Utc));
        let last_modified = headers
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| DateTime::parse_from_rfc2822(s).ok())
            .map(|d| d.with_timezone(&Utc));
        Ok(Some(ObjectHead {
            key: key.to_string(),
            size_bytes,
            content_type,
            sha256,
            expires_at,
            last_modified,
        }))
    }

    async fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        let uri = self.canonical_uri(Some(key));
        let resp = self
            .send_signed(reqwest::Method::DELETE, &uri, &[], &[], Vec::new())
            .await?;
        let status = resp.status().as_u16();
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(StoreError::S3Status { status, body: text })
    }

    async fn list_objects(&self, prefix: Option<&str>) -> Result<Vec<ObjectListItem>, StoreError> {
        let uri = self.canonical_uri(None);
        let mut all = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            let mut query = vec![("list-type".into(), "2".into())];
            if let Some(p) = prefix {
                query.push(("prefix".into(), p.to_string()));
            }
            if let Some(ref token) = continuation {
                query.push(("continuation-token".into(), token.clone()));
            }
            let (status, body) = self.list_page(&uri, &query).await?;
            if !(200..300).contains(&status) {
                return Err(StoreError::S3Status { status, body });
            }
            let (mut items, next_token) = parse_list_objects_v2(&body)?;
            all.append(&mut items);
            if next_token.is_none() {
                break;
            }
            continuation = next_token;
        }
        Ok(all)
    }

    async fn list_multipart_uploads(&self) -> Result<Vec<MultipartUploadInfo>, StoreError> {
        self.list_multipart_uploads_with_max_pages(MAX_LIST_MULTIPART_PAGES)
            .await
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StoreError> {
        let uri = self.canonical_uri(Some(key));
        let query = vec![("uploadId".into(), upload_id.to_string())];
        let resp = self
            .send_signed(reqwest::Method::DELETE, &uri, &query, &[], Vec::new())
            .await?;
        let status = resp.status().as_u16();
        if status == 404 || (200..300).contains(&status) {
            return Ok(());
        }
        let body = resp.text().await.unwrap_or_default();
        Err(StoreError::S3Status { status, body })
    }

    fn presign_get_url(&self, key: &str, expires_in_secs: u64) -> Result<String, StoreError> {
        self.presign_url("GET", key, &[], expires_in_secs)
    }

    fn presign_upload_part_url(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        expires_in_secs: u64,
    ) -> Result<String, StoreError> {
        let extra = vec![
            ("partNumber".into(), part_number.to_string()),
            ("uploadId".into(), upload_id.to_string()),
        ];
        self.presign_url("PUT", key, &extra, expires_in_secs)
    }
}

async fn read_full_chunk(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = file.read(&mut buf[filled..]).await?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

pub fn canonical_query_string(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| {
            (
                utf8_percent_encode(k, AWS_ENCODE_SET).to_string(),
                utf8_percent_encode(v, AWS_ENCODE_SET).to_string(),
            )
        })
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn derive_signing_key(secret: &str, date_stamp: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

fn parse_xml_tag(xml: &str, target: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut inside = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.local_name().as_ref() == target.as_bytes() => {
                inside = true;
            }
            Ok(Event::Text(e)) if inside => {
                if let Ok(t) = e.unescape() {
                    return Some(t.into_owned());
                }
            }
            Ok(Event::End(e)) if e.local_name().as_ref() == target.as_bytes() => {
                inside = false;
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    None
}

fn parse_list_objects_v2(xml: &str) -> Result<(Vec<ObjectListItem>, Option<String>), StoreError> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut items = Vec::new();
    let mut in_contents = false;
    let mut cur_tag = String::new();
    let mut cur_key = String::new();
    let mut cur_size: u64 = 0;
    let mut cur_lm: Option<DateTime<Utc>> = None;
    let mut is_truncated = false;
    let mut next_token: Option<String> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "Contents" {
                    in_contents = true;
                    cur_key.clear();
                    cur_size = 0;
                    cur_lm = None;
                } else {
                    cur_tag = name;
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| StoreError::Xml(err.to_string()))?;
                if in_contents {
                    match cur_tag.as_str() {
                        "Key" => cur_key.push_str(&text),
                        "Size" => cur_size = text.trim().parse().unwrap_or(0),
                        "LastModified" => {
                            if let Ok(dt) = DateTime::parse_from_rfc3339(text.trim()) {
                                cur_lm = Some(dt.with_timezone(&Utc));
                            }
                        }
                        _ => {}
                    }
                } else {
                    match cur_tag.as_str() {
                        "IsTruncated" => is_truncated = text.trim().eq_ignore_ascii_case("true"),
                        "NextContinuationToken" => {
                            let t = text.trim();
                            if !t.is_empty() {
                                next_token = Some(t.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "Contents" {
                    in_contents = false;
                    if !cur_key.is_empty() {
                        items.push(ObjectListItem {
                            key: std::mem::take(&mut cur_key),
                            size_bytes: cur_size,
                            last_modified: cur_lm.unwrap_or_else(Utc::now),
                        });
                    }
                }
                cur_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(StoreError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    if !is_truncated {
        next_token = None;
    }
    Ok((items, next_token))
}

#[derive(Debug, Clone)]
struct ListMultipartUploadsPage {
    uploads: Vec<MultipartUploadInfo>,
    next_key_marker: Option<String>,
    next_upload_id_marker: Option<String>,
}

fn parse_list_multipart_uploads(xml: &str) -> Result<ListMultipartUploadsPage, StoreError> {
    let mut reader = Reader::from_str(xml);
    let mut buf = Vec::new();
    let mut uploads = Vec::new();
    let mut in_upload = false;
    let mut cur_tag = String::new();
    let mut cur_key = String::new();
    let mut cur_id = String::new();
    let mut cur_init: Option<DateTime<Utc>> = None;
    let mut is_truncated = false;
    let mut next_key_marker = String::new();
    let mut next_upload_id_marker = String::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "Upload" {
                    in_upload = true;
                    cur_key.clear();
                    cur_id.clear();
                    cur_init = None;
                } else {
                    cur_tag = name;
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| StoreError::Xml(err.to_string()))?;
                if in_upload {
                    match cur_tag.as_str() {
                        "Key" => cur_key.push_str(&text),
                        "UploadId" => cur_id.push_str(&text),
                        "Initiated" => {
                            if let Ok(dt) = DateTime::parse_from_rfc3339(text.trim()) {
                                cur_init = Some(dt.with_timezone(&Utc));
                            }
                        }
                        _ => {}
                    }
                } else {
                    match cur_tag.as_str() {
                        "IsTruncated" => is_truncated = text.trim().eq_ignore_ascii_case("true"),
                        "NextKeyMarker" => next_key_marker.push_str(&text),
                        "NextUploadIdMarker" => next_upload_id_marker.push_str(&text),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.local_name().as_ref()).to_string();
                if name == "Upload" {
                    in_upload = false;
                    if !cur_key.is_empty() && !cur_id.is_empty() {
                        uploads.push(MultipartUploadInfo {
                            key: std::mem::take(&mut cur_key),
                            upload_id: std::mem::take(&mut cur_id),
                            initiated: cur_init.unwrap_or_else(Utc::now),
                        });
                    }
                }
                cur_tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(err) => return Err(StoreError::Xml(err.to_string())),
            _ => {}
        }
        buf.clear();
    }

    let next_km = next_key_marker.trim().to_string();
    let next_um = next_upload_id_marker.trim().to_string();
    let (next_key_marker, next_upload_id_marker) = if is_truncated && !next_km.is_empty() {
        (
            Some(next_km),
            if next_um.is_empty() {
                None
            } else {
                Some(next_um)
            },
        )
    } else {
        (None, None)
    };

    Ok(ListMultipartUploadsPage {
        uploads,
        next_key_marker,
        next_upload_id_marker,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presigned_url_contains_sigv4_fields_and_preserves_slashes() {
        let store = R2ObjectStore::new(R2Config {
            endpoint: "https://acct123.r2.cloudflarestorage.com".into(),
            bucket: "forge-ci-artifacts".into(),
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            region: "auto".into(),
        })
        .unwrap();
        let url = store
            .presign_get_url("soldr/1234/1/macos-arm64.tar", 900)
            .unwrap();
        assert!(url.starts_with(
            "https://acct123.r2.cloudflarestorage.com/forge-ci-artifacts/soldr/1234/1/macos-arm64.tar?"
        ));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-SignedHeaders=host"));
        assert!(url.contains("X-Amz-Signature="));
        assert!(url.contains("X-Amz-Expires=900"));

        let part_url = store
            .presign_upload_part_url("soldr/1234/1/macos-arm64.tar", "mp-up-42", 3, 600)
            .unwrap();
        assert!(part_url.starts_with(
            "https://acct123.r2.cloudflarestorage.com/forge-ci-artifacts/soldr/1234/1/macos-arm64.tar?"
        ));
        assert!(part_url.contains("partNumber=3"));
        assert!(part_url.contains("uploadId=mp-up-42"));
        assert!(part_url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(part_url.contains("X-Amz-SignedHeaders=host"));
        assert!(part_url.contains("X-Amz-Signature="));
        assert!(part_url.contains("X-Amz-Expires=600"));
    }

    #[test]
    fn xml_parsers_handle_r2_responses() {
        let list_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult>
          <IsTruncated>false</IsTruncated>
          <Contents>
            <Key>soldr/1/a.tar</Key>
            <LastModified>2026-12-01T10:00:00.000Z</LastModified>
            <Size>4096</Size>
          </Contents>
        </ListBucketResult>"#;
        let (items, tok) = parse_list_objects_v2(list_xml).unwrap();
        assert!(tok.is_none());
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].key, "soldr/1/a.tar");
        assert_eq!(items[0].size_bytes, 4096);

        let mp_xml = r#"<ListMultipartUploadsResult>
          <IsTruncated>false</IsTruncated>
          <Upload>
            <Key>soldr/2/orphan.tar</Key>
            <UploadId>up-999</UploadId>
            <Initiated>2026-12-01T01:00:00.000Z</Initiated>
          </Upload>
        </ListMultipartUploadsResult>"#;
        let page = parse_list_multipart_uploads(mp_xml).unwrap();
        assert_eq!(page.uploads.len(), 1);
        assert_eq!(page.uploads[0].upload_id, "up-999");
        assert!(page.next_key_marker.is_none());
        assert!(page.next_upload_id_marker.is_none());

        let mp_trunc = r#"<ListMultipartUploadsResult>
          <IsTruncated>true</IsTruncated>
          <NextKeyMarker>soldr/2/k1.tar</NextKeyMarker>
          <NextUploadIdMarker>up-101</NextUploadIdMarker>
          <Upload>
            <Key>soldr/2/k1.tar</Key>
            <UploadId>up-101</UploadId>
            <Initiated>2026-12-01T01:00:00.000Z</Initiated>
          </Upload>
        </ListMultipartUploadsResult>"#;
        let trunc_page = parse_list_multipart_uploads(mp_trunc).unwrap();
        assert_eq!(trunc_page.uploads.len(), 1);
        assert_eq!(
            trunc_page.next_key_marker.as_deref(),
            Some("soldr/2/k1.tar")
        );
        assert_eq!(trunc_page.next_upload_id_marker.as_deref(), Some("up-101"));
    }

    #[tokio::test]
    async fn list_multipart_uploads_paginates_and_respects_page_cap() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let req_count_srv = req_count.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let count = req_count_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    count.fetch_add(1, Ordering::SeqCst);

                    let body = if first_line.contains("key-marker=k2")
                        && first_line.contains("upload-id-marker=u2")
                    {
                        r#"<ListMultipartUploadsResult>
                          <IsTruncated>false</IsTruncated>
                          <Upload><Key>k3</Key><UploadId>u3</UploadId><Initiated>2026-12-01T03:00:00.000Z</Initiated></Upload>
                        </ListMultipartUploadsResult>"#
                    } else if first_line.contains("key-marker=k1")
                        && first_line.contains("upload-id-marker=u1")
                    {
                        r#"<ListMultipartUploadsResult>
                          <IsTruncated>true</IsTruncated>
                          <NextKeyMarker>k2</NextKeyMarker>
                          <NextUploadIdMarker>u2</NextUploadIdMarker>
                          <Upload><Key>k2</Key><UploadId>u2</UploadId><Initiated>2026-12-01T02:00:00.000Z</Initiated></Upload>
                        </ListMultipartUploadsResult>"#
                    } else {
                        r#"<ListMultipartUploadsResult>
                          <IsTruncated>true</IsTruncated>
                          <NextKeyMarker>k1</NextKeyMarker>
                          <NextUploadIdMarker>u1</NextUploadIdMarker>
                          <Upload><Key>k1</Key><UploadId>u1</UploadId><Initiated>2026-12-01T01:00:00.000Z</Initiated></Upload>
                        </ListMultipartUploadsResult>"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let store = R2ObjectStore::new(R2Config {
            endpoint: format!("http://{addr}"),
            bucket: "test-bucket".into(),
            access_key_id: "AKIA".into(),
            secret_access_key: "SECRET".into(),
            region: "auto".into(),
        })
        .unwrap();

        // Full pagination collects all 3 pages.
        let uploads = store.list_multipart_uploads().await.unwrap();
        let keys: Vec<&str> = uploads.iter().map(|u| u.key.as_str()).collect();
        assert_eq!(keys, vec!["k1", "k2", "k3"]);
        assert_eq!(req_count.load(Ordering::SeqCst), 3);

        // Safety page cap bounds requests to max_pages (2 -> stops after page 2).
        req_count.store(0, Ordering::SeqCst);
        let capped = store
            .list_multipart_uploads_with_max_pages(2)
            .await
            .unwrap();
        let capped_keys: Vec<&str> = capped.iter().map(|u| u.key.as_str()).collect();
        assert_eq!(capped_keys, vec!["k1", "k2"]);
        assert_eq!(req_count.load(Ordering::SeqCst), 2);
    }
}
