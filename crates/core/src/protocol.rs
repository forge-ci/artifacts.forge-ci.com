use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum permitted length of an artifact key in bytes.
pub const MAX_KEY_LEN: usize = 512;

/// Default TTL for ephemeral CI artifacts (24 hours).
pub const DEFAULT_TTL_SECS: u64 = 24 * 3600;

/// Hard maximum TTL permitted by the service (72 hours) so aggressive cleanup is guaranteed.
pub const MAX_TTL_SECS: u64 = 72 * 3600;

/// Minimum TTL permitted (60 seconds).
pub const MIN_TTL_SECS: u64 = 60;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("artifact key is empty")]
    EmptyKey,
    #[error("artifact key exceeds maximum length ({MAX_KEY_LEN} bytes)")]
    KeyTooLong,
    #[error("artifact key contains invalid character or path segment: {0}")]
    InvalidKey(String),
    #[error("invalid sha256 hex digest")]
    InvalidSha256,
    #[error("invalid Range header: {0}")]
    InvalidRange(String),
}

/// Validate and normalize an artifact key (e.g. `soldr/12345/1/macos-arm64.tar`).
/// Rejects leading/trailing slashes, empty segments, `.` or `..` segments, backslashes,
/// whitespace, and non-ASCII/control characters to prevent path traversal and S3 key weirdness.
pub fn validate_artifact_key(raw: &str) -> Result<String, ProtocolError> {
    let key = raw.trim_start_matches('/');
    if key.is_empty() {
        return Err(ProtocolError::EmptyKey);
    }
    if key.len() > MAX_KEY_LEN {
        return Err(ProtocolError::KeyTooLong);
    }
    if key.ends_with('/') {
        return Err(ProtocolError::InvalidKey("trailing slash".into()));
    }
    for segment in key.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ProtocolError::InvalidKey(format!(
                "disallowed segment '{segment}'"
            )));
        }
        for b in segment.bytes() {
            let ok =
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'@' | b':');
            if !ok {
                return Err(ProtocolError::InvalidKey(format!(
                    "disallowed byte 0x{b:02x}"
                )));
            }
        }
    }
    Ok(key.to_string())
}

/// Validate and normalize an artifact key prefix (e.g. `soldr/12345` or `soldr/12345/` -> `soldr/12345/`).
/// Rejects empty prefixes, double slashes, `.`/`..` traversal segments, and disallowed characters.
pub fn validate_artifact_prefix(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim_start_matches('/');
    let without_trailing = trimmed.strip_suffix('/').unwrap_or(trimmed);
    let normalized = validate_artifact_key(without_trailing)?;
    Ok(format!("{normalized}/"))
}

/// Validate a lowercase or uppercase 64-character hex SHA-256 digest and return lowercase.
pub fn validate_sha256_hex(raw: &str) -> Result<String, ProtocolError> {
    let trimmed = raw.trim().strip_prefix("sha256:").unwrap_or(raw.trim());
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ProtocolError::InvalidSha256);
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Clamp requested TTL into `[MIN_TTL_SECS, max_ttl_secs]`.
pub fn clamp_ttl(requested: Option<u64>, default_ttl: u64, max_ttl: u64) -> u64 {
    let v = requested.unwrap_or(default_ttl);
    v.clamp(MIN_TTL_SECS, max_ttl)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactPhase {
    Pending,
    Uploading,
    Committing,
    Ready,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub key: String,
    #[serde(default)]
    pub expected_size: Option<u64>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UploadInitRequest {
    #[serde(default, alias = "size_bytes")]
    pub expected_size: Option<u64>,
    #[serde(default, alias = "sha256")]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub content_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeletePrefixResponse {
    pub prefix: String,
    pub deleted_r2_objects: u64,
    pub deleted_entries: u64,
    pub bytes_reclaimed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub key: String,
    pub upload_id: String,
    pub state: ArtifactPhase,
    pub upload_url: String,
    pub download_url: String,
    pub lease_url: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadChunkResponse {
    pub key: String,
    pub upload_id: String,
    pub written_bytes: u64,
    #[serde(default)]
    pub deduplicated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadCompleteResponse {
    pub key: String,
    pub upload_id: String,
    pub state: ArtifactPhase,
    pub size_bytes: u64,
    pub sha256: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2InitRequest {
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    /// `upload_id` of this uploader's previous direct-to-R2 session for the same key, whose R2
    /// multipart upload was lost (`NoSuchUpload`) or whose part URLs expired. The server aborts
    /// that session and starts a fresh multipart upload instead of answering 409 Conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_upload_id: Option<String>,
}

/// Body of `POST /v1/direct-r2/abort/{key}`: the uploader gives up on its direct-to-R2
/// session, so the server fails it and aborts its R2 multipart upload right away instead of
/// leaving it `Uploading` (and blocking a fresh `init` with 409) until the janitor reaps it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2AbortRequest {
    pub upload_id: String,
}

/// Response of `POST /v1/direct-r2/abort/{key}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2AbortResponse {
    pub key: String,
    /// `true` when a live session with this `upload_id` was failed and its multipart aborted.
    pub aborted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2PartUrl {
    pub part_number: u32,
    pub offset: u64,
    pub size: u64,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum DirectR2InitResponse {
    RelayChunked {
        key: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        upload_id: Option<String>,
        reason: String,
    },
    DirectR2 {
        key: String,
        upload_id: String,
        r2_upload_id: String,
        part_size: u64,
        parts: Vec<DirectR2PartUrl>,
        expires_at: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2CompletedPart {
    pub part_number: u32,
    pub etag: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectR2CompleteRequest {
    pub upload_id: String,
    pub parts: Vec<DirectR2CompletedPart>,
    #[serde(default)]
    pub sha256: Option<String>,
    #[serde(default)]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LeaseResponse {
    RedirectR2 {
        key: String,
        url: String,
        size_bytes: u64,
        sha256: Option<String>,
        expires_in_secs: u64,
    },
    StreamLease {
        key: String,
        lease_id: String,
        stream_url: String,
        state: ArtifactPhase,
        written_bytes: u64,
        expected_bytes: Option<u64>,
        sha256: Option<String>,
        lease_ttl_secs: u64,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SweepRequest {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub include_r2: Option<bool>,
}

/// Parsed single HTTP byte range (`bytes=start-` or `bytes=start-end`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    pub start: u64,
    pub end_inclusive: Option<u64>,
}

impl ByteRange {
    pub fn parse(header: &str) -> Result<Self, ProtocolError> {
        let s = header.trim();
        let rest = s
            .strip_prefix("bytes=")
            .ok_or_else(|| ProtocolError::InvalidRange("missing bytes= prefix".into()))?;
        if rest.contains(',') {
            return Err(ProtocolError::InvalidRange(
                "multi-range not supported".into(),
            ));
        }
        let (start_s, end_s) = rest
            .split_once('-')
            .ok_or_else(|| ProtocolError::InvalidRange("missing dash".into()))?;
        if start_s.is_empty() {
            return Err(ProtocolError::InvalidRange(
                "suffix byte range not supported on live streams".into(),
            ));
        }
        let start: u64 = start_s
            .parse()
            .map_err(|_| ProtocolError::InvalidRange("invalid start".into()))?;
        let end_inclusive = if end_s.is_empty() {
            None
        } else {
            let end: u64 = end_s
                .parse()
                .map_err(|_| ProtocolError::InvalidRange("invalid end".into()))?;
            if end < start {
                return Err(ProtocolError::InvalidRange("end < start".into()));
            }
            Some(end)
        };
        Ok(Self {
            start,
            end_inclusive,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation_accepts_valid_and_rejects_traversal() {
        assert_eq!(
            validate_artifact_key("soldr/12345/1/macos-arm64.tar").unwrap(),
            "soldr/12345/1/macos-arm64.tar"
        );
        assert_eq!(
            validate_artifact_key("/soldr/123/a_b+c@1:2.tar.zst").unwrap(),
            "soldr/123/a_b+c@1:2.tar.zst"
        );
        assert!(validate_artifact_key("").is_err());
        assert!(validate_artifact_key("../etc/passwd").is_err());
        assert!(validate_artifact_key("soldr/../secret").is_err());
        assert!(validate_artifact_key("soldr/./x").is_err());
        assert!(validate_artifact_key("soldr//x").is_err());
        assert!(validate_artifact_key("soldr/x/").is_err());
        assert!(validate_artifact_key("soldr/a\\b").is_err());
        assert!(validate_artifact_key("soldr/a\0b").is_err());
        assert!(validate_artifact_key("soldr/space name").is_err());
        assert!(validate_artifact_key(&"a".repeat(MAX_KEY_LEN + 1)).is_err());
    }

    #[test]
    fn prefix_validation_normalizes_and_rejects_traversal() {
        assert_eq!(
            validate_artifact_prefix("soldr/12345").unwrap(),
            "soldr/12345/"
        );
        assert_eq!(
            validate_artifact_prefix("/soldr/12345/").unwrap(),
            "soldr/12345/"
        );
        assert_eq!(
            validate_artifact_prefix("forge-ci/soldr/12345/sub/").unwrap(),
            "forge-ci/soldr/12345/sub/"
        );
        assert!(validate_artifact_prefix("").is_err());
        assert!(validate_artifact_prefix("/").is_err());
        assert!(validate_artifact_prefix("soldr/123//").is_err());
        assert!(validate_artifact_prefix("soldr/../other/").is_err());
        assert!(validate_artifact_prefix("soldr/./123/").is_err());
    }

    #[test]
    fn range_parser_handles_open_and_closed_ranges() {
        assert_eq!(
            ByteRange::parse("bytes=0-").unwrap(),
            ByteRange {
                start: 0,
                end_inclusive: None
            }
        );
        assert_eq!(
            ByteRange::parse("bytes=1024-2047").unwrap(),
            ByteRange {
                start: 1024,
                end_inclusive: Some(2047)
            }
        );
        assert!(ByteRange::parse("bytes=10-5").is_err());
        assert!(ByteRange::parse("bytes=-500").is_err());
        assert!(ByteRange::parse("bytes=0-1,2-3").is_err());
    }
}
