use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Download,
    Upload,
    Admin,
}

/// Token store supporting separate Upload, Download, and Admin bearer tokens.
/// Admin tokens satisfy Upload and Download; Upload tokens also satisfy Download.
/// All comparisons are done in constant time over SHA-256 digests so token length is never leaked.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    upload_hashes: Vec<[u8; 32]>,
    download_hashes: Vec<[u8; 32]>,
    admin_hashes: Vec<[u8; 32]>,
    allow_anonymous: bool,
}

impl AuthConfig {
    pub fn open_for_tests() -> Self {
        Self {
            allow_anonymous: true,
            ..Default::default()
        }
    }

    pub fn from_raw_tokens(
        upload_tokens: impl IntoIterator<Item = String>,
        download_tokens: impl IntoIterator<Item = String>,
        admin_tokens: impl IntoIterator<Item = String>,
    ) -> Self {
        let hash_list = |iter: Vec<String>| -> Vec<[u8; 32]> {
            iter.into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(|s| hash_token(&s))
                .collect()
        };
        Self {
            upload_hashes: hash_list(upload_tokens.into_iter().collect()),
            download_hashes: hash_list(download_tokens.into_iter().collect()),
            admin_hashes: hash_list(admin_tokens.into_iter().collect()),
            allow_anonymous: false,
        }
    }

    pub fn from_csv_env(
        upload_csv: Option<&str>,
        download_csv: Option<&str>,
        admin_csv: Option<&str>,
    ) -> Self {
        let split = |v: Option<&str>| -> Vec<String> {
            v.unwrap_or("")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };
        Self::from_raw_tokens(split(upload_csv), split(download_csv), split(admin_csv))
    }

    pub fn is_authorized(&self, bearer_token: Option<&str>, required: Role) -> bool {
        if self.allow_anonymous {
            return true;
        }
        let Some(raw) = bearer_token else {
            return false;
        };
        if raw.is_empty() {
            return false;
        }
        let candidate = hash_token(raw);
        let in_admin = contains_ct(&self.admin_hashes, &candidate);
        let in_upload = contains_ct(&self.upload_hashes, &candidate);
        let in_download = contains_ct(&self.download_hashes, &candidate);

        match required {
            Role::Admin => in_admin,
            Role::Upload => in_admin || in_upload,
            Role::Download => in_admin || in_upload || in_download,
        }
    }

    pub fn has_any_tokens(&self) -> bool {
        self.allow_anonymous
            || !self.admin_hashes.is_empty()
            || !self.upload_hashes.is_empty()
            || !self.download_hashes.is_empty()
    }
}

fn hash_token(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    h.finalize().into()
}

fn contains_ct(haystack: &[[u8; 32]], needle: &[u8; 32]) -> bool {
    let mut matched = subtle::Choice::from(0u8);
    for item in haystack {
        matched |= item.ct_eq(needle);
    }
    bool::from(matched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_hierarchy_and_rejection() {
        let auth = AuthConfig::from_raw_tokens(
            vec!["up-secret".into()],
            vec!["dl-secret".into()],
            vec!["adm-secret".into()],
        );
        assert!(auth.is_authorized(Some("adm-secret"), Role::Admin));
        assert!(auth.is_authorized(Some("adm-secret"), Role::Upload));
        assert!(auth.is_authorized(Some("adm-secret"), Role::Download));

        assert!(!auth.is_authorized(Some("up-secret"), Role::Admin));
        assert!(auth.is_authorized(Some("up-secret"), Role::Upload));
        assert!(auth.is_authorized(Some("up-secret"), Role::Download));

        assert!(!auth.is_authorized(Some("dl-secret"), Role::Admin));
        assert!(!auth.is_authorized(Some("dl-secret"), Role::Upload));
        assert!(auth.is_authorized(Some("dl-secret"), Role::Download));

        assert!(!auth.is_authorized(None, Role::Download));
        assert!(!auth.is_authorized(Some("wrong"), Role::Download));
    }
}
