//! Ed25519 HTTP Request Authentication & Scoped API Key Guard (`H-007`).
//!
//! Verifies domain-separated Ed25519 signatures over canonicalized HTTP requests:
//! `GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`
//!
//! Enforces:
//! 1. Registered API key lookup (`401 UNAUTHORIZED` if unknown or missing headers).
//! 2. Timestamp skew window (`±30_000` ms by default, `401 UNAUTHORIZED` if expired/skewed).
//! 3. Bounded `(key_id, nonce)` replay cache (`401 UNAUTHORIZED` on replay, `429 TOO_MANY_REQUESTS` if full).
//! 4. Strict Ed25519 signature verification (`verifying_key.verify_strict`, `401 UNAUTHORIZED`).
//! 5. Endpoint scope authorization (`403 FORBIDDEN` if insufficient [`ApiScope`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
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
use sqlx::{PgPool, Row};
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

    #[error("replay cache capacity reached")]
    ReplayCacheFull,

    #[error("invalid Ed25519 signature")]
    InvalidSignature,

    #[error("insufficient scope: requires {0:?}")]
    InsufficientScope(ApiScope),

    #[error("replay store unavailable: {0}")]
    ReplayStoreUnavailable(String),
}

impl AuthError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InsufficientScope(_) => StatusCode::FORBIDDEN,
            Self::ReplayCacheFull => StatusCode::TOO_MANY_REQUESTS,
            Self::ReplayStoreUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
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
/// `GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`
pub fn build_canonical_signing_string(
    key_id: &str,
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
        "{CANONICAL_DOMAIN_PREFIX}\n{key_id}\n{method_upper}\n{path}\n{canonical_query}\n{body_hash}\n{timestamp_ms}\n{nonce}"
    )
}

/// Helper for signing canonical HTTP requests with an Ed25519 [`SigningKey`], returning 64-byte hex signature.
#[allow(clippy::too_many_arguments)]
pub fn sign_canonical_request(
    signing_key: &SigningKey,
    key_id: &str,
    method: &str,
    path: &str,
    query: Option<&str>,
    body: &[u8],
    timestamp_ms: i64,
    nonce: &str,
) -> String {
    let msg = build_canonical_signing_string(
        key_id,
        method,
        path,
        query,
        body,
        timestamp_ms,
        nonce,
    );
    let sig = signing_key.sign(msg.as_bytes());
    hex::encode(sig.to_bytes())
}

#[derive(Default)]
struct ReplayCache {
    seen: HashMap<(String, String), i64>,
    expiry_heap: BinaryHeap<Reverse<(i64, String, String)>>,
}

impl ReplayCache {
    fn prune_expired(&mut self, now_ms: i64) {
        while let Some(Reverse((exp, _, _))) = self.expiry_heap.peek() {
            if *exp < now_ms {
                let Reverse((popped_exp, k, n)) =
                    self.expiry_heap.pop().expect("peeked entry must exist");
                let key = (k, n);
                if self.seen.get(&key) == Some(&popped_exp) {
                    self.seen.remove(&key);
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
    ) -> Result<(), AuthError> {
        self.prune_expired(now_ms);
        let key = (key_id.to_string(), nonce.to_string());
        if let Some(&existing_exp) = self.seen.get(&key) {
            if existing_exp >= now_ms {
                return Err(AuthError::ReplayDetected);
            }
        }

        if self.seen.len() >= max_entries.max(1) {
            return Err(AuthError::ReplayCacheFull);
        }

        self.seen.insert(key.clone(), expires_at_ms);
        self.expiry_heap
            .push(Reverse((expires_at_ms, key.0, key.1)));
        Ok(())
    }
}

struct ParsedAuthHeaders<'a> {
    key_id: &'a str,
    nonce: &'a str,
    timestamp_ms: i64,
    entry: &'a ApiKeyEntry,
    signature: Signature,
}

/// Thread-safe Ed25519 request authenticator and scope enforcer.
#[derive(Clone)]
pub struct ApiAuthGuard {
    keys: Arc<BTreeMap<String, ApiKeyEntry>>,
    replay_cache: Arc<Mutex<ReplayCache>>,
    pg_replay_pool: Option<PgPool>,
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
            pg_replay_pool: None,
            max_skew_ms: DEFAULT_MAX_SKEW_MS,
            max_replay_entries: DEFAULT_MAX_REPLAY_ENTRIES,
        }
    }

    pub fn with_postgres_replay_store(mut self, pool: PgPool) -> Self {
        self.pg_replay_pool = Some(pool);
        self
    }

    pub fn with_max_skew_ms(mut self, max_skew_ms: i64) -> Self {
        self.max_skew_ms = max_skew_ms.max(0);
        self
    }

    /// Sets the maximum number of active nonces retained in the replay cache.
    ///
    /// Clamped to at least `1` (defaults to [`DEFAULT_MAX_REPLAY_ENTRIES`]).
    pub fn with_max_replay_entries(mut self, max_entries: usize) -> Self {
        self.max_replay_entries = max_entries.max(1);
        self
    }

    fn validate_headers_and_skew<'a>(
        &'a self,
        headers: &'a HeaderMap,
        now_ms: i64,
    ) -> Result<ParsedAuthHeaders<'a>, AuthError> {
        let key_id = extract_header_str(headers, HEADER_KEY_ID)?;
        let ts_str = extract_header_str(headers, HEADER_TIMESTAMP_MS)?;
        let nonce = extract_header_str(headers, HEADER_NONCE)?;
        let sig_hex = extract_header_str(headers, HEADER_SIGNATURE)?;

        if key_id.is_empty() || key_id.contains('\n') || key_id.contains('\r') {
            return Err(AuthError::InvalidHeader(HEADER_KEY_ID));
        }
        if nonce.is_empty() || nonce.contains('\n') || nonce.contains('\r') {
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

        // 2. Timestamp within allowed skew window (±30_000 ms) without signed-subtraction overflow.
        if now_ms.abs_diff(timestamp_ms) > u64::try_from(self.max_skew_ms).unwrap_or(0) {
            return Err(AuthError::TimestampSkew);
        }

        Ok(ParsedAuthHeaders {
            key_id,
            nonce,
            timestamp_ms,
            entry,
            signature,
        })
    }

    fn verify_strict_signature(
        parsed: &ParsedAuthHeaders<'_>,
        method: &Method,
        uri: &Uri,
        body: &[u8],
    ) -> Result<(), AuthError> {
        let canonical = build_canonical_signing_string(
            parsed.key_id,
            method.as_str(),
            uri.path(),
            uri.query(),
            body,
            parsed.timestamp_ms,
            parsed.nonce,
        );
        parsed
            .entry
            .verifying_key
            .verify_strict(canonical.as_bytes(), &parsed.signature)
            .map_err(|_| AuthError::InvalidSignature)
    }

    fn enforce_scope(entry: &ApiKeyEntry, required_scope: ApiScope) -> Result<(), AuthError> {
        if !entry.scopes.contains(&required_scope) {
            return Err(AuthError::InsufficientScope(required_scope));
        }
        Ok(())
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
        let parsed = self.validate_headers_and_skew(headers, now_ms)?;

        // 3. Fast read-only replay check before signature verification (does not mutate cache on bad sig).
        {
            let mut cache = self.replay_cache.lock().expect("replay cache mutex poisoned");
            if cache.contains(parsed.key_id, parsed.nonce, now_ms) {
                return Err(AuthError::ReplayDetected);
            }
        }

        // 4. Verify strict Ed25519 signature over canonical domain-separated message.
        Self::verify_strict_signature(&parsed, method, uri, body)?;

        // Commit (key_id, nonce) into bounded replay cache atomically after signature succeeds.
        let expires_at_ms = parsed.timestamp_ms.saturating_add(self.max_skew_ms);
        {
            let mut cache = self.replay_cache.lock().expect("replay cache mutex poisoned");
            cache.check_and_insert(
                parsed.key_id,
                parsed.nonce,
                expires_at_ms,
                now_ms,
                self.max_replay_entries,
            )?;
        }

        // 5. Enforce required scope for the endpoint.
        Self::enforce_scope(parsed.entry, required_scope)?;

        Ok(parsed.key_id.to_string())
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

    /// Verifies headers, key registry, timestamp skew, Ed25519 strict signature, and
    /// shared PostgreSQL replay store (when configured) or in-memory replay cache at `now_ms`.
    pub async fn verify_http_request_at_async(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        required_scope: ApiScope,
        now_ms: i64,
    ) -> Result<String, AuthError> {
        let Some(pool) = &self.pg_replay_pool else {
            return self.verify_http_request_at(
                method,
                uri,
                headers,
                body,
                required_scope,
                now_ms,
            );
        };

        let parsed = self.validate_headers_and_skew(headers, now_ms)?;
        Self::verify_strict_signature(&parsed, method, uri, body)?;

        let mut tx = pool
            .begin()
            .await
            .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?;

        sqlx::query("DELETE FROM api_replay_nonces WHERE expires_at_ms < $1")
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?;

        if sqlx::query("SELECT 1 FROM api_replay_nonces WHERE key_id = $1 AND nonce = $2")
            .bind(parsed.key_id)
            .bind(parsed.nonce)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?
            .is_some()
        {
            return Err(AuthError::ReplayDetected);
        }

        let cnt_row = sqlx::query("SELECT COUNT(*)::BIGINT AS cnt FROM api_replay_nonces")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?;
        let cnt: i64 = cnt_row.get("cnt");
        if usize::try_from(cnt).unwrap_or(0) >= self.max_replay_entries {
            return Err(AuthError::ReplayCacheFull);
        }

        let expires_at_ms = parsed.timestamp_ms.saturating_add(self.max_skew_ms);
        let insert_res = sqlx::query(
            "INSERT INTO api_replay_nonces (key_id, nonce, expires_at_ms) VALUES ($1, $2, $3) ON CONFLICT (key_id, nonce) DO NOTHING",
        )
        .bind(parsed.key_id)
        .bind(parsed.nonce)
        .bind(expires_at_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?;

        if insert_res.rows_affected() == 0 {
            return Err(AuthError::ReplayDetected);
        }

        tx.commit()
            .await
            .map_err(|e| AuthError::ReplayStoreUnavailable(e.to_string()))?;

        Self::enforce_scope(parsed.entry, required_scope)?;

        Ok(parsed.key_id.to_string())
    }

    /// Verifies the request asynchronously against the current UTC millisecond clock.
    pub async fn verify_http_request_async(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        required_scope: ApiScope,
    ) -> Result<String, AuthError> {
        self.verify_http_request_at_async(
            method,
            uri,
            headers,
            body,
            required_scope,
            Utc::now().timestamp_millis(),
        )
        .await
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

    if let Err(err) = guard
        .verify_http_request_async(
            &parts.method,
            &parts.uri,
            &parts.headers,
            &body_bytes,
            required_scope,
        )
        .await
    {
        return err.into_response();
    }

    let reconstructed = Request::from_parts(parts, Body::from(body_bytes));
    next.run(reconstructed).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn make_headers(
        key_id: &str,
        timestamp_ms: i64,
        nonce: &str,
        sig_hex: &str,
    ) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HEADER_KEY_ID, HeaderValue::from_str(key_id).unwrap());
        headers.insert(
            HEADER_TIMESTAMP_MS,
            HeaderValue::from_str(&timestamp_ms.to_string()).unwrap(),
        );
        headers.insert(HEADER_NONCE, HeaderValue::from_str(nonce).unwrap());
        headers.insert(HEADER_SIGNATURE, HeaderValue::from_str(sig_hex).unwrap());
        headers
    }

    #[test]
    fn replay_cache_min_heap_prunes_earlier_expirations_behind_future_skewed_entry() {
        let mut cache = ReplayCache::default();
        let t0 = 1_000_000;

        // Future-skewed entry inserted first (expires at t0 + 1000).
        cache
            .check_and_insert("k1", "future-skew", t0 + 1_000, t0, 2)
            .unwrap();
        // Earlier-expiring entry inserted second (expires at t0 + 100).
        cache
            .check_and_insert("k1", "earlier", t0 + 100, t0, 2)
            .unwrap();

        // At t0 + 200, "earlier" has expired even though "future-skew" has not.
        // Min-heap must prune "earlier" so inserting a new entry succeeds.
        assert!(
            cache
                .check_and_insert("k1", "new-nonce", t0 + 500, t0 + 200, 2)
                .is_ok()
        );
        assert!(!cache.contains("k1", "earlier", t0 + 200));
        assert!(cache.contains("k1", "future-skew", t0 + 200));
    }

    #[test]
    fn full_replay_cache_returns_429_without_evicting_active_nonces() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let guard = ApiAuthGuard::new(vec![ApiKeyEntry {
            key_id: "key-1".to_string(),
            verifying_key: sk.verifying_key(),
            scopes: BTreeSet::from([ApiScope::Read]),
        }])
        .with_max_replay_entries(0); // Clamped to 1

        let now_ms = 2_000_000;
        let uri: Uri = "/v1/ledger/invariants".parse().unwrap();

        let sig1 = sign_canonical_request(&sk, "key-1", "GET", uri.path(), None, b"", now_ms, "n1");
        let h1 = make_headers("key-1", now_ms, "n1", &sig1);
        assert_eq!(
            guard
                .verify_http_request_at(&Method::GET, &uri, &h1, b"", ApiScope::Read, now_ms)
                .unwrap(),
            "key-1"
        );

        // Cache is at capacity (1). New valid nonce must be rejected with 429 ReplayCacheFull.
        let sig2 = sign_canonical_request(&sk, "key-1", "GET", uri.path(), None, b"", now_ms, "n2");
        let h2 = make_headers("key-1", now_ms, "n2", &sig2);
        let err = guard
            .verify_http_request_at(&Method::GET, &uri, &h2, b"", ApiScope::Read, now_ms)
            .unwrap_err();
        assert!(matches!(err, AuthError::ReplayCacheFull));
        assert_eq!(err.status_code(), StatusCode::TOO_MANY_REQUESTS);

        // Active nonce "n1" was NOT evicted and must still trigger ReplayDetected (401).
        let replay_err = guard
            .verify_http_request_at(&Method::GET, &uri, &h1, b"", ApiScope::Read, now_ms)
            .unwrap_err();
        assert!(matches!(replay_err, AuthError::ReplayDetected));
        assert_eq!(replay_err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn cross_key_id_signature_replay_and_invalid_key_id_are_rejected() {
        let shared_sk = SigningKey::from_bytes(&[9u8; 32]);
        let guard = ApiAuthGuard::new(vec![
            ApiKeyEntry {
                key_id: "key-a".to_string(),
                verifying_key: shared_sk.verifying_key(),
                scopes: BTreeSet::from([ApiScope::Read]),
            },
            ApiKeyEntry {
                key_id: "key-b".to_string(),
                verifying_key: shared_sk.verifying_key(),
                scopes: BTreeSet::from([ApiScope::Read]),
            },
        ]);

        let now_ms = 3_000_000;
        let uri: Uri = "/v1/ledger/invariants".parse().unwrap();
        let sig_for_a = sign_canonical_request(
            &shared_sk,
            "key-a",
            "GET",
            uri.path(),
            None,
            b"",
            now_ms,
            "n-cross",
        );

        // Replaying key-a's signature with header key_id="key-b" must fail signature verification.
        let headers_b = make_headers("key-b", now_ms, "n-cross", &sig_for_a);
        let err = guard
            .verify_http_request_at(&Method::GET, &uri, &headers_b, b"", ApiScope::Read, now_ms)
            .unwrap_err();
        assert!(matches!(err, AuthError::InvalidSignature));

        // Empty key_id must return InvalidHeader(HEADER_KEY_ID).
        let empty_headers = make_headers("", now_ms, "n-empty", &sig_for_a);
        let empty_err = guard
            .verify_http_request_at(&Method::GET, &uri, &empty_headers, b"", ApiScope::Read, now_ms)
            .unwrap_err();
        assert!(matches!(empty_err, AuthError::InvalidHeader(HEADER_KEY_ID)));
    }

    #[test]
    fn extreme_timestamp_skew_i64_bounds_reject_without_panic() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let guard = ApiAuthGuard::new(vec![ApiKeyEntry {
            key_id: "key-1".to_string(),
            verifying_key: sk.verifying_key(),
            scopes: BTreeSet::from([ApiScope::Read]),
        }]);
        let uri: Uri = "/v1/ledger/invariants".parse().unwrap();

        for (now_ms, ts_ms) in [(i64::MAX, i64::MIN), (i64::MIN, i64::MAX)] {
            let sig = sign_canonical_request(
                &sk,
                "key-1",
                "GET",
                uri.path(),
                None,
                b"",
                ts_ms,
                "n-extreme",
            );
            let headers = make_headers("key-1", ts_ms, "n-extreme", &sig);
            let err = guard
                .verify_http_request_at(&Method::GET, &uri, &headers, b"", ApiScope::Read, now_ms)
                .unwrap_err();
            assert!(matches!(err, AuthError::TimestampSkew));
        }
    }
}
