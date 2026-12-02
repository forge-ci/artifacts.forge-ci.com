use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forge_artifacts_core::{JanitorReport, LeaseResponse, SweepRequest, UploadCompleteResponse};
use futures::StreamExt;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::fs::{File, OpenOptions};
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use tracing::{info, warn};

use crate::chunked::{upload_file_chunked, ChunkedUploadOptions, ChunkedUploadRequest};
use crate::daemon::HandoffResponse;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("server returned HTTP {status}: {body}")]
    ServerStatus { status: u16, body: String },
    #[error("artifact not found after waiting {waited_secs}s: {key}")]
    NotFoundTimeout { key: String, waited_secs: u64 },
    #[error("SHA-256 verification failed: expected {expected}, got {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid path: {0}")]
    InvalidPath(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchOptions {
    /// How long to wait/poll if the producer has not yet registered the key.
    pub wait_for_registration: Duration,
    /// Maximum Range-resume retries if a live stream drops transiently.
    pub max_stream_retries: usize,
    /// Optional explicit SHA-256 to verify against (in addition to server header/lease SHA-256).
    pub expected_sha256: Option<String>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            wait_for_registration: Duration::from_secs(30),
            max_stream_retries: 5,
            expected_sha256: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchResult {
    pub key: String,
    pub mode: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub output_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "via", rename_all = "snake_case")]
pub enum HandoffOutcome {
    Daemon(HandoffResponse),
    DirectUpload(UploadCompleteResponse),
}

pub struct ArtifactClient {
    base_url: String,
    token: Option<String>,
    http: Client,
    /// Separate client that does NOT send our Bearer token when following presigned R2 URLs!
    r2_http: Client,
    chunk_upload_opts: ChunkedUploadOptions,
}

impl ArtifactClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Result<Self, ClientError> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let r2_http = Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(1800))
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token,
            http,
            r2_http,
            chunk_upload_opts: ChunkedUploadOptions::default(),
        })
    }

    pub fn with_chunk_upload_options(mut self, opts: ChunkedUploadOptions) -> Self {
        self.chunk_upload_opts = opts;
        self
    }

    /// Hand off a file to the local runner uploader daemon by streaming its body over HTTP
    /// (`PUT /v1/handoff/{key}`), falling back to direct streaming upload to `artifacts.forge-ci.com`
    /// if `fallback_direct` is true.
    pub async fn handoff(
        &self,
        daemon_url: Option<&str>,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
        move_source: bool,
        fallback_direct: bool,
    ) -> Result<HandoffOutcome, ClientError> {
        if let Some(durl) = daemon_url {
            let meta = tokio::fs::metadata(src_path).await?;
            let file = File::open(src_path).await?;
            let stream = ReaderStream::with_capacity(file, 64 * 1024);
            let endpoint = format!(
                "{}/v1/handoff/{}",
                durl.trim_end_matches('/'),
                key.trim_start_matches('/')
            );
            let mut req = self
                .r2_http
                .put(&endpoint)
                .timeout(Duration::from_secs(600))
                .header("content-type", "application/octet-stream")
                .header("x-artifact-size", meta.len().to_string())
                .body(reqwest::Body::wrap_stream(stream));
            if let Some(ttl) = ttl_secs {
                req = req.header("x-artifact-ttl-secs", ttl.to_string());
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    let parsed = resp
                        .json::<HandoffResponse>()
                        .await
                        .map_err(|e| ClientError::Http(e.to_string()))?;
                    if move_source {
                        let _ = tokio::fs::remove_file(src_path).await;
                    }
                    return Ok(HandoffOutcome::Daemon(parsed));
                }
                Ok(resp) => {
                    let st = resp.status().as_u16();
                    let txt = resp.text().await.unwrap_or_default();
                    if !fallback_direct {
                        return Err(ClientError::ServerStatus {
                            status: st,
                            body: txt,
                        });
                    }
                    warn!(
                        status = st,
                        "local uploader daemon returned error; falling back to direct upload"
                    );
                }
                Err(e) => {
                    if !fallback_direct {
                        return Err(ClientError::Http(e.to_string()));
                    }
                    warn!(error = %e, "local uploader daemon unreachable; falling back to direct upload");
                }
            }
        }

        let uploaded = self.upload_file_direct(key, src_path, ttl_secs).await?;
        Ok(HandoffOutcome::DirectUpload(uploaded))
    }

    /// Directly upload a local file using sequential 4 MiB HTTP chunks
    /// (`POST /v1/upload-chunk/{key}` + `POST /v1/upload-complete/{key}`).
    pub async fn upload_file_direct(
        &self,
        key: &str,
        src_path: &Path,
        ttl_secs: Option<u64>,
    ) -> Result<UploadCompleteResponse, ClientError> {
        let (size, sha256) = compute_file_sha256(src_path).await?;
        let req = ChunkedUploadRequest {
            base_url: &self.base_url,
            token: self.token.as_deref(),
            key,
            file_path: src_path,
            size_bytes: size,
            sha256: &sha256,
            content_type: "application/octet-stream",
            ttl_secs,
            existing_upload_id: None,
        };

        let max_session_attempts = 3usize;
        let mut session_backoff = self.chunk_upload_opts.initial_chunk_backoff;
        for attempt in 1..=max_session_attempts {
            match upload_file_chunked(&self.http, &req, &self.chunk_upload_opts).await {
                Ok(resp) => return Ok(resp),
                Err(err) if err.is_retryable() && attempt < max_session_attempts => {
                    warn!(
                        key,
                        attempt,
                        error = %err.message(),
                        "direct chunked upload session failed transiently; re-registering from offset 0"
                    );
                    tokio::time::sleep(session_backoff).await;
                    session_backoff = (session_backoff * 2).min(Duration::from_secs(30));
                }
                Err(err) => {
                    return Err(match err.status() {
                        Some(status) => ClientError::ServerStatus {
                            status,
                            body: err.message().to_string(),
                        },
                        None => ClientError::Http(err.message().to_string()),
                    });
                }
            }
        }
        unreachable!("loop returns on final attempt")
    }

    /// Fetch an artifact using the lease protocol:
    /// - If Ready in R2 -> direct download from presigned R2 URL.
    /// - If Pending / Uploading / Committing -> join cut-through disk-spooled stream,
    ///   stalling cleanly as bytes arrive and resuming via Range if a transient drop occurs.
    pub async fn fetch(
        &self,
        key: &str,
        dest_path: &Path,
        opts: FetchOptions,
    ) -> Result<FetchResult, ClientError> {
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                tokio::fs::create_dir_all(parent).await?;
            }
        }
        let part_path = dest_path.with_extension("forge-part");
        let lease_url = format!("{}/v1/lease/{}", self.base_url, key.trim_start_matches('/'));
        let deadline = Instant::now() + opts.wait_for_registration;

        let lease = loop {
            let mut req = self.http.post(&lease_url);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;
            let status = resp.status();
            if status == StatusCode::NOT_FOUND && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                if status == StatusCode::NOT_FOUND {
                    return Err(ClientError::NotFoundTimeout {
                        key: key.to_string(),
                        waited_secs: opts.wait_for_registration.as_secs(),
                    });
                }
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            break resp
                .json::<LeaseResponse>()
                .await
                .map_err(|e| ClientError::Http(e.to_string()))?;
        };

        let (mode, expected_sha, total_written, actual_sha) = match lease {
            LeaseResponse::RedirectR2 { url, sha256, .. } => {
                info!(key, "fetching artifact directly from presigned R2 URL");
                let (written, got_sha) = self.download_url_to_file(&url, &part_path, false).await?;
                ("r2_direct".to_string(), sha256, written, got_sha)
            }
            LeaseResponse::StreamLease {
                stream_url, sha256, ..
            } => {
                info!(key, "joining live cut-through spool stream");
                let full_url =
                    if stream_url.starts_with("http://") || stream_url.starts_with("https://") {
                        stream_url
                    } else {
                        format!("{}{}", self.base_url, stream_url)
                    };
                let (written, got_sha) = self
                    .download_stream_with_resume(&full_url, &part_path, opts.max_stream_retries)
                    .await?;
                // If SHA-256 wasn't known at lease start, fetch final SHA-256 via HEAD now!
                let final_sha = match sha256 {
                    Some(s) => Some(s),
                    None => self.head_sha256(key).await,
                };
                ("stream_lease".to_string(), final_sha, written, got_sha)
            }
        };

        let verify_target = opts.expected_sha256.or(expected_sha);
        if let Some(exp) = verify_target {
            if exp != actual_sha {
                let _ = tokio::fs::remove_file(&part_path).await;
                return Err(ClientError::DigestMismatch {
                    expected: exp,
                    actual: actual_sha,
                });
            }
        }

        tokio::fs::rename(&part_path, dest_path).await?;
        Ok(FetchResult {
            key: key.to_string(),
            mode,
            size_bytes: total_written,
            sha256: actual_sha,
            output_path: dest_path.to_path_buf(),
        })
    }

    async fn head_sha256(&self, key: &str) -> Option<String> {
        let url = format!(
            "{}/v1/artifacts/{}",
            self.base_url,
            key.trim_start_matches('/')
        );
        let mut req = self.http.head(&url);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.ok()?;
        resp.headers()
            .get("x-artifact-sha256")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
    }

    async fn download_url_to_file(
        &self,
        url: &str,
        part_path: &Path,
        use_auth: bool,
    ) -> Result<(u64, String), ClientError> {
        let client = if use_auth { &self.http } else { &self.r2_http };
        let mut req = client.get(url);
        if use_auth {
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }
        let mut file = File::create(part_path).await?;
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res.map_err(|e| ClientError::Http(e.to_string()))?;
            file.write_all(&chunk).await?;
            hasher.update(&chunk);
            written += chunk.len() as u64;
        }
        file.flush().await?;
        Ok((written, hex::encode(hasher.finalize())))
    }

    async fn download_stream_with_resume(
        &self,
        stream_url: &str,
        part_path: &Path,
        max_retries: usize,
    ) -> Result<(u64, String), ClientError> {
        let mut offset = 0u64;
        let mut hasher = Sha256::new();
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(part_path)
            .await?;

        let mut attempts = 0usize;
        loop {
            let mut req = self.http.get(stream_url);
            if let Some(ref tok) = self.token {
                req = req.bearer_auth(tok);
            }
            if offset > 0 {
                req = req.header("range", format!("bytes={offset}-"));
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempts >= max_retries {
                        return Err(ClientError::Http(e.to_string()));
                    }
                    attempts += 1;
                    tokio::time::sleep(Duration::from_millis(250 * attempts as u64)).await;
                    continue;
                }
            };

            let status = resp.status();
            // Server may redirect to R2 if the artifact finished committing between lease and connect!
            if status == StatusCode::FOUND || status == StatusCode::TEMPORARY_REDIRECT {
                if let Some(loc) = resp.headers().get("location").and_then(|v| v.to_str().ok()) {
                    let loc = loc.to_string();
                    drop(file);
                    return self.download_url_to_file(&loc, part_path, false).await;
                }
            }
            if status == StatusCode::GONE {
                let body = resp.text().await.unwrap_or_default();
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(ClientError::ServerStatus {
                    status: status.as_u16(),
                    body,
                });
            }

            let mut stream = resp.bytes_stream();
            let mut stream_err: Option<String> = None;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(chunk) => {
                        file.write_all(&chunk).await?;
                        hasher.update(&chunk);
                        offset += chunk.len() as u64;
                    }
                    Err(e) => {
                        stream_err = Some(e.to_string());
                        break;
                    }
                }
            }
            file.flush().await?;

            if let Some(err_msg) = stream_err {
                if attempts >= max_retries {
                    return Err(ClientError::Http(err_msg));
                }
                attempts += 1;
                warn!(offset, attempt = attempts, error = %err_msg, "stream interrupted; attempting Range resume");
                tokio::time::sleep(Duration::from_millis(200 * attempts as u64)).await;
                continue;
            }
            return Ok((offset, hex::encode(hasher.finalize())));
        }
    }

    pub async fn sweep(
        &self,
        dry_run: bool,
        include_r2: bool,
    ) -> Result<JanitorReport, ClientError> {
        let url = format!("{}/v1/admin/janitor/sweep", self.base_url);
        let mut req = self.http.post(&url).json(&SweepRequest {
            dry_run,
            include_r2: Some(include_r2),
        });
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(ClientError::ServerStatus {
                status: status.as_u16(),
                body,
            });
        }
        resp.json::<JanitorReport>()
            .await
            .map_err(|e| ClientError::Http(e.to_string()))
    }
}

async fn compute_file_sha256(path: &Path) -> Result<(u64, String), std::io::Error> {
    use tokio::io::AsyncReadExt;
    let mut f = File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Bundle one or more files/directories into an uncompressed tar archive (preserving executable bits).
/// Avoids wasting CPU re-compressing already-zstd-compressed `.tar.zst` archives.
pub fn pack_paths_to_tar(
    base_dir: Option<&Path>,
    inputs: &[PathBuf],
    out_tar: &Path,
) -> Result<(), ClientError> {
    let out_file = std::fs::File::create(out_tar)?;
    let mut builder = tar::Builder::new(out_file);
    builder.follow_symlinks(false);
    for input in inputs {
        let abs = if input.is_absolute() {
            input.clone()
        } else if let Some(base) = base_dir {
            let joined = base.join(input);
            if input.exists() && (input.strip_prefix(base).is_ok() || !joined.exists()) {
                input.clone()
            } else {
                joined
            }
        } else {
            input.clone()
        };
        let rel: PathBuf = if let Some(base) = base_dir {
            abs.strip_prefix(base)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .or_else(|| {
                    let canon_abs = std::fs::canonicalize(&abs).ok()?;
                    let canon_base = std::fs::canonicalize(base).ok()?;
                    canon_abs
                        .strip_prefix(&canon_base)
                        .ok()
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(Path::to_path_buf)
                })
                .unwrap_or_else(|| PathBuf::from(abs.file_name().unwrap_or_default()))
        } else {
            PathBuf::from(abs.file_name().unwrap_or_default())
        };
        if abs.is_dir() {
            builder.append_dir_all(&rel, &abs)?;
        } else if abs.is_file() {
            builder.append_path_with_name(&abs, &rel)?;
        } else {
            return Err(ClientError::InvalidPath(format!(
                "input path does not exist: {}",
                abs.display()
            )));
        }
    }
    builder.finish()?;
    Ok(())
}

/// Extract a `.tar` archive cleanly into `dest_dir` (rejecting path traversal entries).
pub fn extract_tar_atomic(tar_path: &Path, dest_dir: &Path) -> Result<(), ClientError> {
    std::fs::create_dir_all(dest_dir)?;
    let file = std::fs::File::open(tar_path)?;
    let mut archive = tar::Archive::new(file);
    archive.set_preserve_permissions(true);
    archive.unpack(dest_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_tar_entries(tar_path: &Path) -> Vec<String> {
        let file = std::fs::File::open(tar_path).unwrap();
        let mut archive = tar::Archive::new(file);
        let mut names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    struct CwdGuard(PathBuf);

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.0);
        }
    }

    #[test]
    fn pack_paths_to_tar_handles_base_dir_prefixed_and_relative_inputs_identically() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dist = tmp.path().join("dist");
        std::fs::create_dir_all(dist.join("package")).unwrap();
        std::fs::write(dist.join("package/soldr"), b"binary-bytes").unwrap();
        std::fs::write(dist.join("tests.tar.zst"), b"archive-bytes").unwrap();

        let prev = std::env::current_dir().unwrap();
        let _guard = CwdGuard(prev);
        std::env::set_current_dir(tmp.path()).unwrap();

        // 1. --base-dir dist --path dist/package --path dist/tests.tar.zst
        let tar_prefixed = tmp.path().join("prefixed.tar");
        pack_paths_to_tar(
            Some(Path::new("dist")),
            &[
                PathBuf::from("dist/package"),
                PathBuf::from("dist/tests.tar.zst"),
            ],
            &tar_prefixed,
        )
        .unwrap();

        // 2. --base-dir dist --path package --path tests.tar.zst
        let tar_relative = tmp.path().join("relative.tar");
        pack_paths_to_tar(
            Some(Path::new("dist")),
            &[PathBuf::from("package"), PathBuf::from("tests.tar.zst")],
            &tar_relative,
        )
        .unwrap();

        // 3. --base-dir ./dist --path dist/package --path dist/tests.tar.zst (canonicalized strip_prefix)
        let tar_dotslash = tmp.path().join("dotslash.tar");
        pack_paths_to_tar(
            Some(Path::new("./dist")),
            &[
                PathBuf::from("dist/package"),
                PathBuf::from("dist/tests.tar.zst"),
            ],
            &tar_dotslash,
        )
        .unwrap();

        let entries_prefixed = list_tar_entries(&tar_prefixed);
        let entries_relative = list_tar_entries(&tar_relative);
        let entries_dotslash = list_tar_entries(&tar_dotslash);

        assert_eq!(entries_prefixed, entries_relative);
        assert_eq!(entries_prefixed, entries_dotslash);
        assert!(entries_prefixed.contains(&"package/soldr".to_string()));
        assert!(entries_prefixed.contains(&"tests.tar.zst".to_string()));
    }
}
