//! Ed25519 HTTP Request Authentication & Scoped API Key Guard (`H-007`).
//!
//! Verifies domain-separated Ed25519 signatures over canonicalized HTTP requests:
//! `GCEX-V1-HTTP-AUTH\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`
//!
//! Enforces:
//! 1. Registered API key lookup (`401 UNAUTHORIZED` if unknown or missing headers).
//! 2. Timestamp skew window (`±30_000` ms by default, `401 UNAUTHORIZED` if expired/skewed).
//! 3. Bounded `(key_id, nonce)` replay cache (`401 UNAUTHORIZED` on replay).
//! 4. Strict Ed25519 signature verification (`verifying_key.verify_strict`, `401 UNAUTHORIZED`).
//! 5. Endpoint scope authorization (`403 FORBIDDEN` if insufficient [`ApiScope`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use axum::{
    Json,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const CANONICAL_DOMAIN_PREFIX: &str = "GCEX-V1-HTTP-AUTH";
pub const HEADER_KEY_ID: &str = "x-gcex-key-id";
pub const HEADER_TIMESTAMP_MS: &str = "x-gcex-timestamp-ms";
pub const HEADER_NONCE: &str = "x-gcex-nonce";
pub const HEADER_SIGNATURE: &str = "x-gcex-signature";

pub const DEFAULT_MAX_SKEW_MS: i64 = 30_000;
pub const DEFAULT_MAX_REPLAY_ENTRIES: usize = 100_000;
const MAX_AUTH_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Authorization scopes enforced on `exchange-api` endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ApiScope {
    Read,
    Trade,
    Withdraw,
}

/// Registered API key entry with Ed25519 verifying key and granted scopes.
#[derive(Debug, Clone)]
pub struct ApiKeyEntry {
    pub key_id: String,
    pub verifying_key: VerifyingKey,
    pub scopes: BTreeSet<ApiScope>,
}

/// Authentication / authorization failure mapped to `401` or `403`.
#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or invalid auth header '{0}'")]
    InvalidHeader(&'static str),

    #[error("unknown API key")]
    UnknownKey,

    #[error("request timestamp outside allowed skew window")]
    TimestampSkew,

    #[error("replayed (key_id, nonce) pair")]
    ReplayDetected,

    #[error("invalid Ed25519 signature")]
    InvalidSignature,

    #[error("insufficient scope: requires {0:?}")]
    InsufficientScope(ApiScope),
}

impl AuthError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InsufficientScope(_) => StatusCode::FORBIDDEN,
            Self::InvalidHeader(_)
            | Self::UnknownKey
            | Self::TimestampSkew
            | Self::ReplayDetected
            | Self::InvalidSignature => StatusCode::UNAUTHORIZED,
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        (status, Json(serde_json::json!({ "error": self.to_string() }))).into_response()
    }
}

/// Sorts query `key=value` pairs lexicographically so parameter reordering cannot confuse verification.
pub fn canonicalize_query(query: Option<&str>) -> String {
    let Some(raw) = query else {
        return String::new();
    };
    if raw.is_empty() {
        return String::new();
    }

    let mut pairs: Vec<(&str, Option<&str>)> = raw
        .split('&')
        .filter(|seg| !seg.is_empty())
        .map(|seg| match seg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (seg, None),
        })
        .collect();

    pairs.sort_unstable_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(&b.1)));

    pairs
        .into_iter()
        .map(|(k, v)| match v {
            Some(val) => format!("{k}={val}"),
            None => k.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Computes lowercase hex SHA-256 of the raw request body.
pub fn sha256_hex(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// Builds the domain-separated canonical signing string:
/// `GCEX-V1-HTTP-AUTH\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`
pub fn build_canonical_signing_string(
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    timestamp_ms: i64,
    nonce: &str,
) -> String {
    let method_upper = method.to_ascii_uppercase();
    let canonical_query = canonicalize_query(query);
    let body_hash = sha256_hex(body);
    format!(
        "{CANONICAL_DOMAIN_PREFIX}\n{method_upper}\n{path}\n{canonical_query}\n{body_hash}\n{timestamp_ms}\n{nonce}"
    )
}

/// Helper for signing canonical HTTP requests with an Ed25519 [`SigningKey`], returning 64-byte hex signature.
pub fn sign_canonical_request(
    signing_key: &SigningKey,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    timestamp_ms: i64,
    nonce: &str,
) -> String {
    let msg = build_canonical_signing_string(method, path, query, body, timestamp_ms, nonce);
    let sig = signing_key.sign(msg.as_bytes());
    hex::encode(sig.to_bytes())
}

#[derive(Default)]
struct ReplayCache {
    seen: HashMap<(String, String), i64>,
    order: VecDeque<(String, String, i64)>,
}

impl ReplayCache {
    fn prune_expired(&mut self, now_ms: i64) {
        while let Some((_, _, exp)) = self.order.front() {
            if *exp < now_ms {
                if let Some((k, n, popped_exp)) = self.order.pop_front() {
                    if self.seen.get(&(k.clone(), n.clone())) == Some(&popped_exp) {
                        self.seen.remove(&(k, n));
                    }
                }
            } else {
                break;
            }
        }
    }

    fn contains(&mut self, key_id: &str, nonce: &str, now_ms: i64) -> bool {
        self.prune_expired(now_ms);
        if let Some(&exp) = self.seen.get(&(key_id.to_string(), nonce.to_string())) {
            return exp >= now_ms;
        }
        false
    }

    fn check_and_insert(
        &mut self,
        key_id: &str,
        nonce: &str,
        expires_at_ms: i64,
        now_ms: i64,
        max_entries: usize,
    ) -> bool {
        self.prune_expired(now_ms);
        let key = (key_id.to_string(), nonce.to_string());
        if let Some(&existing_exp) = self.seen.get(&key) {
            if existing_exp >= now_ms {
                return false;
            }
        }

        if max_entries > 0 && self.seen.len() >= max_entries {
            self.seen.retain(|_, exp| *exp >= now_ms);
            while self.seen.len() >= max_entries {
                if let Some((k, n, popped_exp)) = self.order.pop_front() {
                    if self.seen.get(&(k.clone(), n.clone())) == Some(&popped_exp) {
                        self.seen.remove(&(k, n));
                    }
                } else {
                    break;
                }
            }
        }

        self.seen.insert(key.clone(), expires_at_ms);
        self.order.push_back((key.0, key.1, expires_at_ms));
        true
    }
}

/// Thread-safe Ed25519 request authenticator and scope enforcer.
#[derive(Clone)]
pub struct ApiAuthGuard {
    keys: Arc<BTreeMap<String, ApiKeyEntry>>,
    replay_cache: Arc<Mutex<ReplayCache>>,
    max_skew_ms: i64,
    max_replay_entries: usize,
}

impl ApiAuthGuard {
    pub fn new(entries: impl IntoIterator<Item = ApiKeyEntry>) -> Self {
        let keys: BTreeMap<String, ApiKeyEntry> = entries
            .into_iter()
            .map(|e| (e.key_id.clone(), e))
            .collect();
        Self {
            keys: Arc::new(keys),
            replay_cache: Arc::new(Mutex::new(ReplayCache::default())),
            max_skew_ms: DEFAULT_MAX_SKEW_MS,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
        }
    }

    pub fn with_max_skew_ms(mut self, max_skew_ms: i64) -> Self {
        self.max_skew_ms = max_skew_ms.max(0);
        self
    }

    pub fn with_max_replay_entries(mut self, max_entries: usize) -> Self {
        self.max_replay_entries = max_entries;
        self
    }

    /// Verifies headers, key registry, timestamp skew, replay cache, Ed25519 strict signature,
    /// and required [`ApiScope`] at `now_ms`.
    pub fn verify_http_request_at(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        required_scope: ApiScope,
        now_ms: i64,
    ) -> Result<String, AuthError> {
        let key_id = extract_header_str(headers, HEADER_KEY_ID)?;
        let ts_str = extract_header_str(headers, HEADER_TIMESTAMP_MS)?;
        let nonce = extract_header_str(headers, HEADER_NONCE)?;
        let sig_hex = extract_header_str(headers, HEADER_SIGNATURE)?;

        if key_id.is_empty()
            || nonce.is_empty()
            || nonce.contains('\n')
            || nonce.contains('\r')
        {
            return Err(AuthError::InvalidHeader(HEADER_NONCE));
        }

        let timestamp_ms: i64 = ts_str
            .parse()
            .map_err(|_| AuthError::InvalidHeader(HEADER_TIMESTAMP_MS))?;

        let sig_bytes = hex::decode(sig_hex)
            .map_err(|_| AuthError::InvalidHeader(HEADER_SIGNATURE))?;
        let sig_array: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuthError::InvalidHeader(HEADER_SIGNATURE))?;
        let signature = Signature::from_bytes(&sig_array);

        // 1. Key exists in registry.
        let entry = self.keys.get(key_id).ok_or(AuthError::UnknownKey)?;

        // 2. Timestamp within allowed skew window (±30_000 ms).
        let skew = now_ms.saturating_sub(timestamp_ms).abs();
        if skew > self.max_skew_ms {
            return Err(AuthError::TimestampSkew);
        }

        // 3. Fast read-only replay check before signature verification (does not mutate cache on bad sig).
        {
            let mut cache = self.replay_cache.lock().expect("replay cache mutex poisoned");
            if cache.contains(key_id, nonce, now_ms) {
                return Err(AuthError::ReplayDetected);
            }
        }

        // 4. Verify strict Ed25519 signature over canonical domain-separated message.
        let canonical = build_canonical_signing_string(
            method.as_str(),
            uri.path(),
            uri.query(),
            body,
            timestamp_ms,
            nonce,
        );
        entry
            .verifying_key
            .verify_strict(canonical.as_bytes(), &signature)
            .map_err(|_| AuthError::InvalidSignature)?;

        // Commit (key_id, nonce) into bounded replay cache atomically after signature succeeds.
        let expires_at_ms = timestamp_ms.saturating_add(self.max_skew_ms);
        {
            let mut cache = self.replay_cache.lock().expect("replay cache mutex poisoned");
            if !cache.check_and_insert(
                key_id,
                nonce,
                expires_at_ms,
                now_ms,
                self.max_replay_entries,
            ) {
                return Err(AuthError::ReplayDetected);
            }
        }

        // 5. Enforce required scope for the endpoint.
        if !entry.scopes.contains(&required_scope) {
            return Err(AuthError::InsufficientScope(required_scope));
        }

        Ok(key_id.to_string())
    }

    /// Verifies the request against the current UTC millisecond clock.
    pub fn verify_http_request(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        required_scope: ApiScope,
    ) -> Result<String, AuthError> {
        self.verify_http_request_at(
            method,
            uri,
            headers,
            body,
            required_scope,
            Utc::now().timestamp_millis(),
        )
    }
}

fn extract_header_str<'a>(
    headers: &'a HeaderMap,
    name: &'static str,
) -> Result<&'a str, AuthError> {
    headers
        .get(name)
        .ok_or(AuthError::InvalidHeader(name))?
        .to_str()
        .map_err(|_| AuthError::InvalidHeader(name))
}

/// Axum middleware enforcing [`ApiAuthGuard`] and the route's required [`ApiScope`].
pub async fn require_scope_middleware(
    State((guard, required_scope)): State<(ApiAuthGuard, ApiScope)>,
    req: Request,
    next: Next,
) -> Response {
    let (parts, body) = req.into_parts();
    let body_bytes = match axum::body::to_bytes(body, MAX_AUTH_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                Json(serde_json::json!({ "error": "request body exceeds maximum allowed size" })),
            )
                .into_response();
        }
    };

    if let Err(err) = guard.verify_http_request(
        &parts.method,
        &parts.uri,
        &parts.headers,
        &body_bytes,
        required_scope,
    ) {
        return err.into_response();
    }

    let reconstructed = Request::from_parts(parts, Body::from(body_bytes));
    next.run(reconstructed).await
}
