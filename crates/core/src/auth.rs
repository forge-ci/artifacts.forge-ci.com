use std::sync::Arc;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::oidc::{verify_scoped_token, OidcExchange};
use crate::protocol::{validate_artifact_key, validate_artifact_prefix};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Download,
    Upload,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
    pub role: Role,
    pub key_prefixes: Option<Vec<String>>,
    pub subject: String,
}

impl AuthPrincipal {
    pub fn has_role(&self, required: Role) -> bool {
        match required {
            Role::Admin => self.role == Role::Admin,
            Role::Upload => matches!(self.role, Role::Admin | Role::Upload),
            Role::Download => true,
        }
    }

    /// Returns `true` iff `raw_key` is a valid artifact key AND falls within at least one
    /// allowed prefix (or the principal is unscoped, i.e. `key_prefixes.is_none()`).
    pub fn allows_key(&self, raw_key: &str) -> bool {
        let Ok(normalized) = validate_artifact_key(raw_key) else {
            return false;
        };
        match &self.key_prefixes {
            None => true,
            Some(prefixes) => prefixes.iter().any(|prefix| {
                let p = prefix.trim_start_matches('/');
                if p.is_empty() {
                    return false;
                }
                if p.ends_with('/') {
                    normalized.starts_with(p)
                } else {
                    normalized == p || normalized.starts_with(&format!("{p}/"))
                }
            }),
        }
    }

    /// Returns `true` iff `normalized_prefix` is a valid artifact prefix AND is equal to or
    /// strictly nested within at least one allowed prefix (or the principal is unscoped).
    /// Broader prefixes (e.g. `soldr/` for a token scoped to `soldr/12345/`) are strictly rejected.
    pub fn allows_prefix(&self, normalized_prefix: &str) -> bool {
        let Ok(req_prefix) = validate_artifact_prefix(normalized_prefix) else {
            return false;
        };
        match &self.key_prefixes {
            None => true,
            Some(prefixes) => prefixes.iter().any(|prefix| {
                let p = prefix.trim_start_matches('/');
                if p.is_empty() {
                    return false;
                }
                if p.ends_with('/') {
                    req_prefix.starts_with(p)
                } else {
                    req_prefix.starts_with(&format!("{p}/"))
                }
            }),
        }
    }
}

/// JSON configuration entry for `ARTIFACTS_SCOPED_TOKENS_JSON`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopedTokenConfig {
    pub token: String,
    pub role: Role,
    #[serde(default)]
    pub key_prefixes: Option<Vec<String>>,
    #[serde(default)]
    pub subject: Option<String>,
}

#[derive(Debug, Clone)]
struct ScopedTokenRecord {
    token_hash: [u8; 32],
    role: Role,
    key_prefixes: Option<Vec<String>>,
    subject: String,
}

/// Token store supporting global Upload/Download/Admin bearer tokens, prefix-scoped multi-tenant
/// tokens (`ARTIFACTS_SCOPED_TOKENS_JSON`), and optional stateless GitHub OIDC minted tokens.
/// Admin tokens satisfy Upload and Download; Upload tokens also satisfy Download.
/// All static token comparisons are done in constant time over SHA-256 digests so token length
/// is never leaked.
#[derive(Debug, Clone, Default)]
pub struct AuthConfig {
    upload_hashes: Vec<[u8; 32]>,
    download_hashes: Vec<[u8; 32]>,
    admin_hashes: Vec<[u8; 32]>,
    scoped_tokens: Vec<ScopedTokenRecord>,
    oidc_signing_secret: Option<Vec<u8>>,
    oidc: Option<Arc<OidcExchange>>,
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
            scoped_tokens: Vec::new(),
            oidc_signing_secret: None,
            oidc: None,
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

    pub fn with_scoped_tokens(mut self, entries: Vec<ScopedTokenConfig>) -> Self {
        for entry in entries {
            let trimmed = entry.token.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized_prefixes = entry.key_prefixes.map(|list| {
                list.into_iter()
                    .map(|p| p.trim().trim_start_matches('/').to_string())
                    .filter(|p| !p.is_empty() && !p.contains(".."))
                    .collect()
            });
            let subject = entry
                .subject
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "scoped-token".to_string());
            self.scoped_tokens.push(ScopedTokenRecord {
                token_hash: hash_token(trimmed),
                role: entry.role,
                key_prefixes: normalized_prefixes,
                subject,
            });
        }
        self
    }

    pub fn with_scoped_tokens_json(self, json: &str) -> Result<Self, serde_json::Error> {
        let trimmed = json.trim();
        if trimmed.is_empty() {
            return Ok(self);
        }
        let entries: Vec<ScopedTokenConfig> = serde_json::from_str(trimmed)?;
        Ok(self.with_scoped_tokens(entries))
    }

    pub fn with_oidc(mut self, exchange: OidcExchange) -> Self {
        self.oidc_signing_secret = Some(exchange.signing_secret().to_vec());
        self.oidc = Some(Arc::new(exchange));
        self
    }

    pub fn oidc_exchange(&self) -> Option<&Arc<OidcExchange>> {
        self.oidc.as_ref()
    }

    /// Authenticate a bearer token without enforcing a specific role yet.
    /// Returns `Some(AuthPrincipal)` if valid (or if `allow_anonymous` is enabled).
    pub fn authenticate_token(&self, bearer_token: Option<&str>) -> Option<AuthPrincipal> {
        if self.allow_anonymous {
            return Some(AuthPrincipal {
                role: Role::Admin,
                key_prefixes: None,
                subject: "anonymous-test".into(),
            });
        }
        let raw = bearer_token?;
        if raw.is_empty() {
            return None;
        }

        let candidate = hash_token(raw);
        let in_admin = contains_ct(&self.admin_hashes, &candidate);
        let in_upload = contains_ct(&self.upload_hashes, &candidate);
        let in_download = contains_ct(&self.download_hashes, &candidate);

        // Scan every scoped token in constant time (no early return on match).
        let mut matched_scoped_idx: Option<usize> = None;
        for (idx, rec) in self.scoped_tokens.iter().enumerate() {
            if bool::from(rec.token_hash.ct_eq(&candidate)) {
                matched_scoped_idx = Some(idx);
            }
        }

        if in_admin {
            return Some(AuthPrincipal {
                role: Role::Admin,
                key_prefixes: None,
                subject: "global-admin".into(),
            });
        }
        if in_upload {
            return Some(AuthPrincipal {
                role: Role::Upload,
                key_prefixes: None,
                subject: "global-upload".into(),
            });
        }
        if in_download {
            return Some(AuthPrincipal {
                role: Role::Download,
                key_prefixes: None,
                subject: "global-download".into(),
            });
        }
        if let Some(idx) = matched_scoped_idx {
            let rec = &self.scoped_tokens[idx];
            return Some(AuthPrincipal {
                role: rec.role,
                key_prefixes: rec.key_prefixes.clone(),
                subject: rec.subject.clone(),
            });
        }

        if let Some(secret) = self.oidc_signing_secret.as_deref() {
            if raw.starts_with("fo1.") {
                return verify_scoped_token(secret, raw);
            }
        }

        None
    }

    /// Authenticate a bearer token and verify it satisfies `required` role.
    pub fn authenticate(
        &self,
        bearer_token: Option<&str>,
        required: Role,
    ) -> Option<AuthPrincipal> {
        let principal = self.authenticate_token(bearer_token)?;
        if principal.has_role(required) {
            Some(principal)
        } else {
            None
        }
    }

    pub fn is_authorized(&self, bearer_token: Option<&str>, required: Role) -> bool {
        self.authenticate(bearer_token, required).is_some()
    }

    pub fn has_any_tokens(&self) -> bool {
        self.allow_anonymous
            || !self.admin_hashes.is_empty()
            || !self.upload_hashes.is_empty()
            || !self.download_hashes.is_empty()
            || !self.scoped_tokens.is_empty()
            || self.oidc_signing_secret.is_some()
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

    #[test]
    fn scoped_tokens_enforce_prefix_boundaries_and_reject_traversal() {
        let json = r#"[
            {
                "token": "soldr-scoped-up",
                "role": "upload",
                "key_prefixes": ["forge-ci/soldr/", "soldr/"],
                "subject": "forge-ci/soldr"
            },
            {
                "token": "empty-prefix-tok",
                "role": "download",
                "key_prefixes": [],
                "subject": "deny-all"
            }
        ]"#;
        let auth = AuthConfig::from_raw_tokens(vec![], vec![], vec!["adm".into()])
            .with_scoped_tokens_json(json)
            .unwrap();

        let p = auth
            .authenticate(Some("soldr-scoped-up"), Role::Upload)
            .expect("scoped upload token");
        assert_eq!(p.subject, "forge-ci/soldr");
        assert!(p.allows_key("forge-ci/soldr/123/a.tar"));
        assert!(p.allows_key("soldr/123/a.tar"));
        assert!(!p.allows_key("forge-ci/other/123/a.tar"));
        assert!(!p.allows_key("soldr-evil/123/a.tar"));
        assert!(!p.allows_key("forge-ci/soldr/../other/a.tar"));
        assert!(auth
            .authenticate(Some("soldr-scoped-up"), Role::Admin)
            .is_none());

        let deny = auth
            .authenticate(Some("empty-prefix-tok"), Role::Download)
            .expect("empty-prefix token authenticates");
        assert!(!deny.allows_key("soldr/1/a.tar"));

        let admin = auth
            .authenticate(Some("adm"), Role::Admin)
            .expect("global admin");
        assert!(admin.allows_key("anything/1/a.tar"));
    }

    #[test]
    fn allows_prefix_enforces_run_and_repo_scope_boundaries() {
        let oidc_principal = AuthPrincipal {
            role: Role::Upload,
            key_prefixes: Some(vec!["soldr/12345/".into(), "forge-ci/soldr/12345/".into()]),
            subject: "forge-ci/soldr:run/12345".into(),
        };
        assert!(oidc_principal.allows_prefix("soldr/12345/"));
        assert!(oidc_principal.allows_prefix("soldr/12345"));
        assert!(oidc_principal.allows_prefix("soldr/12345/attempt-1/"));
        assert!(oidc_principal.allows_prefix("forge-ci/soldr/12345/"));
        assert!(oidc_principal.allows_prefix("forge-ci/soldr/12345/sub"));
        // Reject broader prefixes, sibling runs, other repos, and traversal.
        assert!(!oidc_principal.allows_prefix("soldr/"));
        assert!(!oidc_principal.allows_prefix("forge-ci/soldr/"));
        assert!(!oidc_principal.allows_prefix("soldr/123456/"));
        assert!(!oidc_principal.allows_prefix("soldr/12346/"));
        assert!(!oidc_principal.allows_prefix("other/12345/"));
        assert!(!oidc_principal.allows_prefix("soldr/12345/../12346/"));
        assert!(!oidc_principal.allows_prefix(""));

        let no_trailing = AuthPrincipal {
            role: Role::Upload,
            key_prefixes: Some(vec!["soldr/12345".into()]),
            subject: "no-trailing".into(),
        };
        assert!(no_trailing.allows_prefix("soldr/12345/"));
        assert!(no_trailing.allows_prefix("soldr/12345/sub/"));
        assert!(!no_trailing.allows_prefix("soldr/123450/"));
        assert!(!no_trailing.allows_prefix("soldr/"));

        let deny_all = AuthPrincipal {
            role: Role::Upload,
            key_prefixes: Some(vec![]),
            subject: "deny-all".into(),
        };
        assert!(!deny_all.allows_prefix("soldr/12345/"));

        let unscoped = AuthPrincipal {
            role: Role::Admin,
            key_prefixes: None,
            subject: "global-admin".into(),
        };
        assert!(unscoped.allows_prefix("soldr/12345/"));
        assert!(!unscoped.allows_prefix("soldr/../evil/"));
    }
}
