/**
 * GC-EXCHANGE Authenticated Loopback API Client (ES2022 + WebCrypto Ed25519)
 *
 * SYNTHETIC LOCALHOST LAB ONLY — zero external dependencies, zero real keys, zero real funds.
 * Implements the exact canonical request signing protocol from:
 *   GC-Exchange/lab/crates/exchange-api/src/auth.rs
 *
 * Canonical signing string:
 *   GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}
 *
 * Required auth headers (matching `auth.rs` constants verbatim):
 *   x-gcex-key-id, x-gcex-timestamp-ms, x-gcex-nonce, x-gcex-signature
 */

import { bytesToHex, sha256Hex, validateLoopbackUrl } from './engine.js';

export { validateLoopbackUrl };

export const CANONICAL_DOMAIN_PREFIX = 'GCEX-V1-HTTP-AUTH';
export const HEADER_KEY_ID = 'X-GCEX-Key-Id';
export const HEADER_TIMESTAMP_MS = 'X-GCEX-Timestamp-Ms';
export const HEADER_NONCE = 'X-GCEX-Nonce';
export const HEADER_SIGNATURE = 'X-GCEX-Signature';

/**
 * Deterministic SYNTHETIC LOCALHOST LAB ONLY Ed25519 seeds matching
 * `GC-Exchange/lab/crates/exchange-api/src/main.rs` (`synthetic_auth_guard`).
 * NEVER use these keys outside an isolated loopback lab.
 */
export const SYNTHETIC_LAB_KEYS = Object.freeze({
  'synthetic-read': Object.freeze({
    keyId: 'synthetic-read',
    seedByte: 0x11,
    scopes: Object.freeze(['Read']),
  }),
  'synthetic-trade': Object.freeze({
    keyId: 'synthetic-trade',
    seedByte: 0x22,
    scopes: Object.freeze(['Read', 'Trade']),
  }),
  'synthetic-withdraw': Object.freeze({
    keyId: 'synthetic-withdraw',
    seedByte: 0x33,
    scopes: Object.freeze(['Read', 'Trade', 'Withdraw']),
  }),
});

export const SYNTHETIC_RUST_APPROVERS = Object.freeze([
  'ops_alice',
  'sec_bob',
  'risk_carol',
]);

// RFC 8410 PKCS#8 v1 DER prefix for a 32-byte raw Ed25519 private seed:
// SEQUENCE(46) { INTEGER(0), SEQUENCE(5) { OID 1.3.101.112 }, OCTET STRING(34) { OCTET STRING(32) } }
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const textEncoder = new TextEncoder();

function hexToBytes(hex) {
  const clean = String(hex).trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid hex string: length=${clean.length}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function compareUtf8Bytes(a, b) {
  const ab = textEncoder.encode(a);
  const bb = textEncoder.encode(b);
  const len = Math.min(ab.length, bb.length);
  for (let i = 0; i < len; i++) {
    if (ab[i] !== bb[i]) return ab[i] < bb[i] ? -1 : 1;
  }
  if (ab.length === bb.length) return 0;
  return ab.length < bb.length ? -1 : 1;
}

function toBodyBytes(body) {
  if (body === null || body === undefined) return new Uint8Array(0);
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  return textEncoder.encode(String(body));
}

function randomNonce() {
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return `ui-${bytesToHex(bytes)}`;
}

/**
 * Returns the deterministic 32-byte synthetic seed for a registered lab key ID.
 */
export function getSyntheticLabSeed(keyId) {
  const entry = SYNTHETIC_LAB_KEYS[keyId];
  if (!entry) {
    throw new Error(`Unknown synthetic lab key '${keyId}'`);
  }
  return new Uint8Array(32).fill(entry.seedByte);
}

/**
 * Sorts query `key=value` pairs lexicographically (UTF-8 byte order), matching
 * `exchange_api::auth::canonicalize_query` verbatim.
 */
export function canonicalizeQuery(query) {
  if (!query) return '';
  const raw = query.startsWith('?') ? query.slice(1) : query;
  if (!raw) return '';

  const pairs = raw
    .split('&')
    .filter((seg) => seg.length > 0)
    .map((seg) => {
      const idx = seg.indexOf('=');
      if (idx === -1) return [seg, null];
      return [seg.slice(0, idx), seg.slice(idx + 1)];
    });

  pairs.sort((a, b) => {
    const keyCmp = compareUtf8Bytes(a[0], b[0]);
    if (keyCmp !== 0) return keyCmp;
    if (a[1] === b[1]) return 0;
    if (a[1] === null) return -1;
    if (b[1] === null) return 1;
    return compareUtf8Bytes(a[1], b[1]);
  });

  return pairs.map(([k, v]) => (v === null ? k : `${k}=${v}`)).join('&');
}

/**
 * Builds the domain-separated canonical signing string matching `auth.rs` verbatim:
 * `GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`
 */
export function buildCanonicalSigningString({
  keyId,
  method,
  path,
  query = '',
  body = '',
  timestampMs,
  nonce,
}) {
  const methodUpper = String(method).toUpperCase();
  const canonicalQuery = canonicalizeQuery(query);
  const bodyHash = sha256Hex(toBodyBytes(body));
  return [
    CANONICAL_DOMAIN_PREFIX,
    keyId,
    methodUpper,
    path,
    canonicalQuery,
    bodyHash,
    String(timestampMs),
    nonce,
  ].join('\n');
}

/**
 * Wraps a raw 32-byte Ed25519 seed in RFC 8410 PKCS#8 DER bytes for WebCrypto import.
 */
export function ed25519Pkcs8FromSeed(seedBytes) {
  if (!(seedBytes instanceof Uint8Array) || seedBytes.length !== 32) {
    throw new Error('Ed25519 seed must be a 32-byte Uint8Array');
  }
  const der = new Uint8Array(ED25519_PKCS8_PREFIX.length + seedBytes.length);
  der.set(ED25519_PKCS8_PREFIX, 0);
  der.set(seedBytes, ED25519_PKCS8_PREFIX.length);
  return der;
}

/**
 * Imports a raw 32-byte Ed25519 seed into WebCrypto as a CryptoKey for signing.
 */
export async function importEd25519SigningKey(seedBytes, { extractable = false } = {}) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('WebCrypto crypto.subtle is unavailable in this environment');
  }
  const pkcs8 = ed25519Pkcs8FromSeed(seedBytes);
  return globalThis.crypto.subtle.importKey(
    'pkcs8',
    pkcs8,
    { name: 'Ed25519' },
    extractable,
    ['sign'],
  );
}

/**
 * Derives the matching WebCrypto Ed25519 verifying key from a 32-byte raw seed.
 */
export async function deriveEd25519PublicKeyFromSeed(seedBytes) {
  const privateKey = await importEd25519SigningKey(seedBytes, { extractable: true });
  const jwk = await globalThis.crypto.subtle.exportKey('jwk', privateKey);
  return globalThis.crypto.subtle.importKey(
    'jwk',
    { kty: jwk.kty, crv: jwk.crv, x: jwk.x },
    { name: 'Ed25519' },
    true,
    ['verify'],
  );
}

/**
 * Signs a canonical HTTP request using WebCrypto Ed25519 and returns lowercase hex signature.
 */
export async function signCanonicalRequest({
  seedBytes,
  signingKey = null,
  keyId,
  method,
  path,
  query = '',
  body = '',
  timestampMs,
  nonce,
}) {
  const key = signingKey ?? (await importEd25519SigningKey(seedBytes));
  const canonical = buildCanonicalSigningString({
    keyId,
    method,
    path,
    query,
    body,
    timestampMs,
    nonce,
  });
  const sigBuf = await globalThis.crypto.subtle.sign(
    { name: 'Ed25519' },
    key,
    textEncoder.encode(canonical),
  );
  return bytesToHex(new Uint8Array(sigBuf));
}

/**
 * Verifies a hex Ed25519 signature over a canonical HTTP request.
 */
export async function verifyCanonicalRequest({
  publicKey,
  signatureHex,
  keyId,
  method,
  path,
  query = '',
  body = '',
  timestampMs,
  nonce,
}) {
  const canonical = buildCanonicalSigningString({
    keyId,
    method,
    path,
    query,
    body,
    timestampMs,
    nonce,
  });
  const sigBytes = hexToBytes(signatureHex);
  return globalThis.crypto.subtle.verify(
    { name: 'Ed25519' },
    publicKey,
    sigBytes,
    textEncoder.encode(canonical),
  );
}

/**
 * Builds signed HTTP headers for `exchange-api` (`auth.rs`).
 */
export async function buildSignedHeaders({
  keyId,
  seedBytes = null,
  method,
  path,
  query = '',
  body = '',
  timestampMs = Date.now(),
  nonce = randomNonce(),
  contentType = null,
}) {
  const resolvedSeed = seedBytes ?? getSyntheticLabSeed(keyId);
  const signature = await signCanonicalRequest({
    seedBytes: resolvedSeed,
    keyId,
    method,
    path,
    query,
    body,
    timestampMs,
    nonce,
  });
  const headers = {
    [HEADER_KEY_ID]: keyId,
    [HEADER_TIMESTAMP_MS]: String(timestampMs),
    [HEADER_NONCE]: nonce,
    [HEADER_SIGNATURE]: signature,
  };
  if (contentType) {
    headers['Content-Type'] = contentType;
  }
  return headers;
}

/**
 * Loopback-only authenticated client for `GC-Exchange/lab/crates/exchange-api`.
 * Strictly refuses any non-loopback host (`SECURITY.md`).
 */
export class LoopbackApiClient {
  constructor({
    baseUrl = 'http://127.0.0.1:8088',
    fetchImpl = (...args) => globalThis.fetch(...args),
    timeoutMs = 4000,
  } = {}) {
    this.baseUrl = validateLoopbackUrl(baseUrl);
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
    this._keyCache = new Map();
  }

  setBaseUrl(rawUrl) {
    this.baseUrl = validateLoopbackUrl(rawUrl);
    return this.baseUrl;
  }

  async _getSigningKey(keyId) {
    if (!this._keyCache.has(keyId)) {
      const seed = getSyntheticLabSeed(keyId);
      const key = await importEd25519SigningKey(seed);
      this._keyCache.set(keyId, key);
    }
    return this._keyCache.get(keyId);
  }

  async _request({ method, path, query = '', bodyObj = null, keyId = null }) {
    const validatedBase = validateLoopbackUrl(this.baseUrl);
    const querySuffix = query ? (query.startsWith('?') ? query : `?${query}`) : '';
    const url = `${validatedBase}${path}${querySuffix}`;
    const bodyStr = bodyObj !== null ? JSON.stringify(bodyObj) : '';

    const headers = {};
    let authMeta = null;
    if (keyId) {
      const timestampMs = Date.now();
      const nonce = randomNonce();
      const signingKey = await this._getSigningKey(keyId);
      const signature = await signCanonicalRequest({
        signingKey,
        keyId,
        method,
        path,
        query: querySuffix ? querySuffix.slice(1) : '',
        body: bodyStr,
        timestampMs,
        nonce,
      });
      headers[HEADER_KEY_ID] = keyId;
      headers[HEADER_TIMESTAMP_MS] = String(timestampMs);
      headers[HEADER_NONCE] = nonce;
      headers[HEADER_SIGNATURE] = signature;
      authMeta = { keyId, timestampMs, nonce };
    }
    if (bodyObj !== null) {
      headers['Content-Type'] = 'application/json';
    }

    const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), this.timeoutMs) : null;

    try {
      const init = {
        method,
        headers,
        signal: controller?.signal,
      };
      if (bodyObj !== null) {
        init.body = bodyStr;
      }
      const res = await this.fetchImpl(url, init);
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = { raw: text };
      }
      return {
        ok: res.ok,
        status: res.status,
        url,
        method,
        keyId,
        authMeta,
        data,
        error: res.ok ? null : (data?.error || `HTTP ${res.status}`),
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async fetchHealth() {
    return this._request({ method: 'GET', path: '/health' });
  }

  async fetchInvariants({ keyId = 'synthetic-read' } = {}) {
    return this._request({ method: 'GET', path: '/v1/ledger/invariants', keyId });
  }

  async createAccount({ accountId, asset = 'SYN_BTC' }, { keyId = 'synthetic-trade' } = {}) {
    return this._request({
      method: 'POST',
      path: '/v1/accounts',
      keyId,
      bodyObj: { account_id: accountId, asset },
    });
  }

  async deposit(
    {
      idempotencyKey = `ui-dep-${Date.now()}`,
      correlationId = `corr-ui-dep-${Date.now()}`,
      accountId,
      asset = 'SYN_BTC',
      amountAtomic,
    },
    { keyId = 'synthetic-trade' } = {},
  ) {
    return this._request({
      method: 'POST',
      path: '/v1/deposits',
      keyId,
      bodyObj: {
        idempotency_key: idempotencyKey,
        correlation_id: correlationId,
        account_id: accountId,
        asset,
        amount_atomic: Number(amountAtomic),
      },
    });
  }

  async transfer(
    {
      idempotencyKey = `ui-xfer-${Date.now()}`,
      correlationId = `corr-ui-xfer-${Date.now()}`,
      fromAccount,
      toAccount,
      amountAtomic,
    },
    { keyId = 'synthetic-trade' } = {},
  ) {
    return this._request({
      method: 'POST',
      path: '/v1/transfers',
      keyId,
      bodyObj: {
        idempotency_key: idempotencyKey,
        correlation_id: correlationId,
        from_account: fromAccount,
        to_account: toAccount,
        amount_atomic: Number(amountAtomic),
      },
    });
  }

  async requestWithdrawal(
    {
      idempotencyKey = `ui-wd-${Date.now()}`,
      correlationId = `corr-ui-wd-${Date.now()}`,
      intent,
    },
    { keyId = 'synthetic-withdraw' } = {},
  ) {
    return this._request({
      method: 'POST',
      path: '/v1/withdrawals',
      keyId,
      bodyObj: {
        idempotency_key: idempotencyKey,
        correlation_id: correlationId,
        intent: {
          intent_id: intent.intentId,
          account_id: intent.accountId,
          asset: intent.asset,
          amount_atomic: Number(intent.amountAtomic),
          destination: intent.destination,
          nonce: Number(intent.nonce),
        },
      },
    });
  }

  async approveWithdrawal(
    intentId,
    { correlationId = `corr-ui-app-${Date.now()}`, approver },
    { keyId = 'synthetic-withdraw' } = {},
  ) {
    return this._request({
      method: 'POST',
      path: `/v1/withdrawals/${encodeURIComponent(intentId)}/approve`,
      keyId,
      bodyObj: {
        correlation_id: correlationId,
        approver,
      },
    });
  }

  async relayAudit({ keyId = 'synthetic-trade' } = {}) {
    return this._request({
      method: 'POST',
      path: '/v1/audit/relay',
      keyId,
      bodyObj: {},
    });
  }
}
