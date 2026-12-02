use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use ring::signature::{RsaPublicKeyComponents, RSA_PKCS1_2048_8192_SHA256};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use tokio::sync::RwLock;

use crate::auth::{AuthPrincipal, Role};
use crate::protocol::validate_artifact_key;
use crate::telemetry::unix_now;

type HmacSha256 = Hmac<Sha256>;

pub const DEFAULT_GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";
pub const DEFAULT_GITHUB_OIDC_JWKS_URL: &str =
    "https://token.actions.githubusercontent.com/.well-known/jwks";
pub const DEFAULT_OIDC_AUDIENCE: &str = "https://artifacts.forge-ci.com";
pub const DEFAULT_OIDC_TOKEN_TTL_SECS: u64 = 7200; // 2 hours
const JWKS_CACHE_TTL: Duration = Duration::from_secs(600);

#[derive(Debug, Error)]
pub enum OidcError {
    #[error("malformed JWT: {0}")]
    MalformedToken(String),
    #[error("invalid JWT signature or unknown key")]
    InvalidSignature,
    #[error("invalid JWT claims: {0}")]
    InvalidClaims(String),
    #[error("JWT has expired")]
    Expired,
    #[error("repository owner '{0}' is not in the OIDC allowlist")]
    OwnerNotAllowed(String),
    #[error("failed to fetch JWKS: {0}")]
    JwksFetchFailed(String),
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub signing_secret: Vec<u8>,
    pub audience: String,
    pub allowed_owners: Vec<String>,
    pub jwks_url: String,
    pub expected_issuer: String,
    pub token_ttl_secs: u64,
}

impl OidcConfig {
    pub fn new(
        signing_secret: impl Into<Vec<u8>>,
        audience: Option<String>,
        allowed_owners: Vec<String>,
        jwks_url: Option<String>,
        token_ttl_secs: Option<u64>,
    ) -> Self {
        let normalized_owners = allowed_owners
            .into_iter()
            .map(|o| o.trim().to_ascii_lowercase())
            .filter(|o| !o.is_empty())
            .collect();
        Self {
            signing_secret: signing_secret.into(),
            audience: audience
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_OIDC_AUDIENCE.to_string()),
            allowed_owners: normalized_owners,
            jwks_url: jwks_url
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_GITHUB_OIDC_JWKS_URL.to_string()),
            expected_issuer: DEFAULT_GITHUB_OIDC_ISSUER.to_string(),
            token_ttl_secs: token_ttl_secs
                .unwrap_or(DEFAULT_OIDC_TOKEN_TTL_SECS)
                .max(60),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedTokenPayload {
    pub role: Role,
    pub key_prefixes: Vec<String>,
    pub subject: String,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcExchangeResponse {
    pub token: String,
    pub token_type: String,
    pub role: Role,
    pub subject: String,
    pub key_prefixes: Vec<String>,
    pub expires_in_secs: u64,
    pub expires_at: String,
}

/// Mint a stateless HMAC-SHA256 bearer token (`fo1.<payload_b64>.<sig_b64>`).
pub fn mint_scoped_token(
    secret: &[u8],
    role: Role,
    key_prefixes: Vec<String>,
    subject: String,
    ttl_secs: u64,
) -> (String, u64) {
    let iat = unix_now();
    let exp = iat.saturating_add(ttl_secs);
    let payload = MintedTokenPayload {
        role,
        key_prefixes,
        subject,
        iat,
        exp,
    };
    let payload_json = serde_json::to_vec(&payload).expect("minted token payload serializes");
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
    let signing_input = format!("fo1.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());

    (format!("{signing_input}.{sig_b64}"), exp)
}

/// Verify a stateless `fo1.<payload_b64>.<sig_b64>` bearer token in constant time.
pub fn verify_scoped_token(secret: &[u8], raw_token: &str) -> Option<AuthPrincipal> {
    if secret.is_empty() {
        return None;
    }
    let rest = raw_token.strip_prefix("fo1.")?;
    let (payload_b64, sig_b64) = rest.split_once('.')?;
    if payload_b64.is_empty() || sig_b64.is_empty() || sig_b64.contains('.') {
        return None;
    }
    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).ok()?;
    if sig_bytes.len() != 32 {
        return None;
    }

    let signing_input = format!("fo1.{payload_b64}");
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes).ok()?;

    let payload_bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let payload: MintedTokenPayload = serde_json::from_slice(&payload_bytes).ok()?;
    if unix_now() >= payload.exp {
        return None;
    }

    Some(AuthPrincipal {
        role: payload.role,
        key_prefixes: Some(payload.key_prefixes),
        subject: payload.subject,
    })
}

#[derive(Debug, Clone, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum AudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudienceClaim {
    fn contains(&self, expected: &str) -> bool {
        match self {
            AudienceClaim::Single(s) => s == expected,
            AudienceClaim::Multiple(v) => v.iter().any(|s| s == expected),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum StringOrU64 {
    Str(String),
    Num(u64),
}

impl StringOrU64 {
    fn into_string(self) -> String {
        match self {
            StringOrU64::Str(s) => s,
            StringOrU64::Num(n) => n.to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubOidcClaims {
    iss: String,
    aud: AudienceClaim,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    repository: String,
    repository_owner: String,
    run_id: StringOrU64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct JwksDocument {
    pub keys: Vec<JwkKey>,
}

struct CachedJwks {
    fetched_at: Instant,
    doc: JwksDocument,
}

pub struct OidcExchange {
    config: OidcConfig,
    http: reqwest::Client,
    jwks_cache: RwLock<Option<CachedJwks>>,
}

impl std::fmt::Debug for OidcExchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcExchange")
            .field("audience", &self.config.audience)
            .field("allowed_owners", &self.config.allowed_owners)
            .field("jwks_url", &self.config.jwks_url)
            .field("expected_issuer", &self.config.expected_issuer)
            .field("token_ttl_secs", &self.config.token_ttl_secs)
            .finish()
    }
}

impl OidcExchange {
    pub fn new(config: OidcConfig) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            config,
            http,
            jwks_cache: RwLock::new(None),
        })
    }

    pub fn signing_secret(&self) -> &[u8] {
        &self.config.signing_secret
    }

    async fn fetch_jwks(&self) -> Result<JwksDocument, OidcError> {
        let resp = self
            .http
            .get(&self.config.jwks_url)
            .send()
            .await
            .map_err(|e| OidcError::JwksFetchFailed(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(OidcError::JwksFetchFailed(format!(
                "JWKS endpoint returned HTTP {}",
                resp.status()
            )));
        }
        let doc: JwksDocument = resp
            .json()
            .await
            .map_err(|e| OidcError::JwksFetchFailed(format!("invalid JWKS JSON: {e}")))?;
        let mut cache = self.jwks_cache.write().await;
        *cache = Some(CachedJwks {
            fetched_at: Instant::now(),
            doc: doc.clone(),
        });
        Ok(doc)
    }

    async fn resolve_rsa_jwk(&self, kid: Option<&str>) -> Result<JwkKey, OidcError> {
        let cached = {
            let guard = self.jwks_cache.read().await;
            guard.as_ref().and_then(|c| {
                if c.fetched_at.elapsed() < JWKS_CACHE_TTL {
                    Some(c.doc.clone())
                } else {
                    None
                }
            })
        };

        if let Some(doc) = cached {
            if let Some(k) = find_rsa_key(&doc, kid) {
                return Ok(k);
            }
        }

        // Cache miss, stale cache, or key rotation: refresh JWKS once.
        let fresh = self.fetch_jwks().await?;
        find_rsa_key(&fresh, kid).ok_or(OidcError::InvalidSignature)
    }

    /// Verify a GitHub Actions OIDC RS256 JWT and mint a short-lived Upload-role scoped token
    /// restricted strictly to `<repository_name>/<run_id>/` and `<repository>/<run_id>/`.
    pub async fn exchange_jwt(&self, raw_jwt: &str) -> Result<OidcExchangeResponse, OidcError> {
        let jwt = raw_jwt.trim();
        let mut parts = jwt.split('.');
        let header_b64 = parts
            .next()
            .ok_or_else(|| OidcError::MalformedToken("missing header".into()))?;
        let payload_b64 = parts
            .next()
            .ok_or_else(|| OidcError::MalformedToken("missing payload".into()))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| OidcError::MalformedToken("missing signature".into()))?;
        if parts.next().is_some()
            || header_b64.is_empty()
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err(OidcError::MalformedToken(
                "JWT must contain exactly 3 non-empty segments".into(),
            ));
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid header base64url: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| OidcError::MalformedToken(format!("invalid header JSON: {e}")))?;
        if header.alg != "RS256" {
            return Err(OidcError::InvalidClaims(format!(
                "unsupported JWT algorithm '{}'; only RS256 is permitted",
                header.alg
            )));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid signature base64url: {e}")))?;

        let jwk = self.resolve_rsa_jwk(header.kid.as_deref()).await?;
        let n_b64 = jwk.n.as_deref().ok_or(OidcError::InvalidSignature)?;
        let e_b64 = jwk.e.as_deref().ok_or(OidcError::InvalidSignature)?;
        let n_bytes = URL_SAFE_NO_PAD
            .decode(n_b64)
            .map_err(|_| OidcError::InvalidSignature)?;
        let e_bytes = URL_SAFE_NO_PAD
            .decode(e_b64)
            .map_err(|_| OidcError::InvalidSignature)?;

        let signing_input = format!("{header_b64}.{payload_b64}");
        let public_key = RsaPublicKeyComponents {
            n: &n_bytes,
            e: &e_bytes,
        };
        public_key
            .verify(
                &RSA_PKCS1_2048_8192_SHA256,
                signing_input.as_bytes(),
                &sig_bytes,
            )
            .map_err(|_| OidcError::InvalidSignature)?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| OidcError::MalformedToken(format!("invalid payload base64url: {e}")))?;
        let claims: GitHubOidcClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| OidcError::InvalidClaims(format!("invalid claims JSON: {e}")))?;

        if claims.iss != self.config.expected_issuer {
            return Err(OidcError::InvalidClaims(format!(
                "unexpected issuer '{}'",
                claims.iss
            )));
        }
        if !claims.aud.contains(&self.config.audience) {
            return Err(OidcError::InvalidClaims(format!(
                "JWT audience does not match '{}'",
                self.config.audience
            )));
        }

        let now = unix_now();
        if now >= claims.exp {
            return Err(OidcError::Expired);
        }
        if let Some(nbf) = claims.nbf {
            if now.saturating_add(5) < nbf {
                return Err(OidcError::InvalidClaims(
                    "JWT is not yet valid (nbf)".into(),
                ));
            }
        }

        let owner_lower = claims.repository_owner.trim().to_ascii_lowercase();
        if owner_lower.is_empty()
            || !self
                .config
                .allowed_owners
                .iter()
                .any(|allowed| allowed == &owner_lower)
        {
            return Err(OidcError::OwnerNotAllowed(claims.repository_owner));
        }

        let (repo_owner, repo_name) = claims.repository.split_once('/').ok_or_else(|| {
            OidcError::InvalidClaims("repository claim must be '<owner>/<name>'".into())
        })?;
        if repo_name.contains('/')
            || repo_owner.to_ascii_lowercase() != owner_lower
            || repo_name.is_empty()
        {
            return Err(OidcError::InvalidClaims(
                "repository claim does not match repository_owner".into(),
            ));
        }

        let run_id = claims.run_id.into_string();
        if run_id.is_empty() || !run_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(OidcError::InvalidClaims(
                "run_id claim must be a non-empty numeric string".into(),
            ));
        }

        // Validate constructed prefixes against artifact key syntax so crafted claims cannot inject traversal.
        let short_prefix = format!("{repo_name}/{run_id}/");
        let full_prefix = format!("{repo_owner}/{repo_name}/{run_id}/");
        validate_artifact_key(&format!("{short_prefix}probe"))
            .map_err(|e| OidcError::InvalidClaims(format!("invalid repository/run_id: {e}")))?;
        validate_artifact_key(&format!("{full_prefix}probe"))
            .map_err(|e| OidcError::InvalidClaims(format!("invalid repository/run_id: {e}")))?;

        let key_prefixes = vec![short_prefix, full_prefix];
        let subject = format!("{repo_owner}/{repo_name}:run/{run_id}");
        let (token, exp) = mint_scoped_token(
            &self.config.signing_secret,
            Role::Upload,
            key_prefixes.clone(),
            subject.clone(),
            self.config.token_ttl_secs,
        );
        let expires_at = DateTime::<Utc>::from_timestamp(exp as i64, 0)
            .unwrap_or_else(Utc::now)
            .to_rfc3339();

        Ok(OidcExchangeResponse {
            token,
            token_type: "Bearer".into(),
            role: Role::Upload,
            subject,
            key_prefixes,
            expires_in_secs: self.config.token_ttl_secs,
            expires_at,
        })
    }
}

fn find_rsa_key(doc: &JwksDocument, kid: Option<&str>) -> Option<JwkKey> {
    let mut rsa_keys = doc.keys.iter().filter(|k| k.kty == "RSA");
    match kid {
        Some(wanted) => rsa_keys.find(|k| k.kid.as_deref() == Some(wanted)).cloned(),
        None => {
            let first = rsa_keys.next()?.clone();
            if rsa_keys.next().is_none() {
                Some(first)
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_token_round_trip_and_tamper_rejection() {
        let secret = b"super-secret-signing-key-for-tests";
        let (token, _exp) = mint_scoped_token(
            secret,
            Role::Upload,
            vec!["soldr/123/".into(), "forge-ci/soldr/123/".into()],
            "forge-ci/soldr:run/123".into(),
            3600,
        );
        assert!(token.starts_with("fo1."));

        let principal = verify_scoped_token(secret, &token).expect("valid minted token");
        assert_eq!(principal.role, Role::Upload);
        assert_eq!(principal.subject, "forge-ci/soldr:run/123");
        assert!(principal.allows_key("soldr/123/macos.tar"));
        assert!(principal.allows_key("forge-ci/soldr/123/linux.tar"));
        assert!(!principal.allows_key("soldr/124/macos.tar"));
        assert!(!principal.allows_key("other/123/macos.tar"));
        assert!(!principal.allows_key("soldr/123/../124/macos.tar"));

        // Wrong secret rejected.
        assert!(verify_scoped_token(b"wrong-secret", &token).is_none());

        // Tampered payload rejected.
        let parts: Vec<&str> = token.split('.').collect();
        let tampered = format!("{}.{}x.{}", parts[0], parts[1], parts[2]);
        assert!(verify_scoped_token(secret, &tampered).is_none());
    }

    #[test]
    fn expired_minted_token_is_rejected() {
        let secret = b"expiry-test-secret";
        let payload = MintedTokenPayload {
            role: Role::Upload,
            key_prefixes: vec!["soldr/1/".into()],
            subject: "forge-ci/soldr:run/1".into(),
            iat: 100,
            exp: 200,
        };
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
        let signing_input = format!("fo1.{payload_b64}");
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let expired = format!("{signing_input}.{sig_b64}");
        assert!(verify_scoped_token(secret, &expired).is_none());
    }
}
