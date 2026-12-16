/**
 * GC-EXCHANGE Synthetic Research Core Engine (ES2022 + BigInt)
 *
 * Strictly synthetic laboratory module — zero real funds, zero real keys.
 * Mirrors the invariants of GC-Exchange/lab/crates:
 *  - Pure BigInt integer-tick matching engine (FIFO price-time priority, STP, 17 bps zero-dust fees)
 *  - Double-entry ledger (conservation sum == 0n, non-negative enforcement on non-omnibus accounts)
 *  - Synchronous FIPS 180-4 SHA-256 + tamper-evident AuditBus (GCEX-V1-AUDIT-CHAIN)
 *  - 2-of-3 FROST custody & withdrawal policy engine (GCEX-V1-WITHDRAWAL-INTENT, velocity cap, consume-on-sign)
 */

export const BPS_DENOMINATOR = 10_000n;
export const DEFAULT_FEE_BPS = 17n;
export const GENESIS_HASH = '0000000000000000000000000000000000000000000000000000000000000000';

export const Side = Object.freeze({
  Bid: 'Bid',
  Ask: 'Ask',
});

export const SelfTradePolicy = Object.freeze({
  CancelResting: 'CancelResting',
  RejectTaker: 'RejectTaker',
});

export const AccountKind = Object.freeze({
  User: 'User',
  Escrow: 'Escrow',
  Fee: 'Fee',
  SystemOmnibus: 'SystemOmnibus',
});

export const IntentStatus = Object.freeze({
  Pending: 'Pending',
  Approved: 'Approved',
  Committed: 'Committed',
  Signed: 'Signed',
  BroadcastSimulated: 'BroadcastSimulated',
  Rejected: 'Rejected',
});

/**
 * Pair specifications:
 * priceTicks * qtyAtomic = quoteAtomic (exact BigInt integer scaling, zero floating point).
 * Example for SYN_BTC/SYN_USD:
 *   BASE_SCALE  = 10_000n (1e-4 SYN_BTC per atomic unit, 4 decimals)
 *   PRICE_SCALE = 100n    ($0.01 per tick, 2 decimals)
 *   QUOTE_SCALE = 1_000_000n (1e-6 SYN_USD per atomic unit, 6 decimals)
 */
export const MARKET_PAIRS = Object.freeze({
  'SYN_BTC/SYN_USD': {
    symbol: 'SYN_BTC/SYN_USD',
    baseAsset: 'SYN_BTC',
    quoteAsset: 'SYN_USD',
    baseDecimals: 4,
    priceDecimals: 2,
    quoteDecimals: 6,
    baseScale: 10_000n,
    priceScale: 100n,
    quoteScale: 1_000_000n,
    initialPriceTicks: 9_642_000n, // $96,420.00
    tickStep: 500n, // $5.00
    lotStep: 100n, // 0.0100 SYN_BTC
    velocityCapAtomic: 50_000n, // 5.0000 SYN_BTC per 24h
  },
  'SYN_ETH/SYN_USD': {
    symbol: 'SYN_ETH/SYN_USD',
    baseAsset: 'SYN_ETH',
    quoteAsset: 'SYN_USD',
    baseDecimals: 4,
    priceDecimals: 2,
    quoteDecimals: 6,
    baseScale: 10_000n,
    priceScale: 100n,
    quoteScale: 1_000_000n,
    initialPriceTicks: 342_850n, // $3,428.50
    tickStep: 50n, // $0.50
    lotStep: 1_000n, // 0.1000 SYN_ETH
    velocityCapAtomic: 500_000n, // 50.0000 SYN_ETH per 24h
  },
  'SYN_SOL/SYN_USD': {
    symbol: 'SYN_SOL/SYN_USD',
    baseAsset: 'SYN_SOL',
    quoteAsset: 'SYN_USD',
    baseDecimals: 4,
    priceDecimals: 2,
    quoteDecimals: 6,
    baseScale: 10_000n,
    priceScale: 100n,
    quoteScale: 1_000_000n,
    initialPriceTicks: 18_420n, // $184.20
    tickStep: 5n, // $0.05
    lotStep: 5_000n, // 0.5000 SYN_SOL
    velocityCapAtomic: 5_000_000n, // 500.0000 SYN_SOL per 24h
  },
});

const textEncoder = new TextEncoder();

// ============================================================================
// Pure Synchronous FIPS 180-4 SHA-256 Implementation (Browser + Node offline)
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function sha256Bytes(input) {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const bitLen = BigInt(data.length) * 8n;
  // Pad to 64-byte block boundary: data + 0x80 + zeros + 8-byte BE bit length
  const rem = (data.length + 9) % 64;
  const padZeroCount = rem === 0 ? 0 : 64 - rem;
  const padded = new Uint8Array(data.length + 1 + padZeroCount + 8);
  padded.set(data, 0);
  padded[data.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setBigUint64(padded.length - 8, bitLen, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < padded.length; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  outView.setUint32(0, h0, false);
  outView.setUint32(4, h1, false);
  outView.setUint32(8, h2, false);
  outView.setUint32(12, h3, false);
  outView.setUint32(16, h4, false);
  outView.setUint32(20, h5, false);
  outView.setUint32(24, h6, false);
  outView.setUint32(28, h7, false);
  return out;
}

export function bytesToHex(bytes) {
  let hex = '';
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function sha256Hex(input) {
  return bytesToHex(sha256Bytes(input));
}

function u32BE(n) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, Number(n), false);
  return buf;
}

function u64BE(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

function i128BE(val) {
  const two128 = 1n << 128n;
  let v = BigInt(val);
  if (v < 0n) {
    v = two128 + v;
  }
  const buf = new Uint8Array(16);
  for (let i = 15; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return buf;
}

function concatBytes(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

function lenPrefixedUtf8(str) {
  const b = textEncoder.encode(str);
  return concatBytes([u32BE(b.length), b]);
}

// ============================================================================
// Fixed-Point Formatting & Parsing (Zero Floating Point in Math)
// ============================================================================

export function formatScaled(atomicValue, decimals, { showSign = false, trimTrailing = false } = {}) {
  const v = BigInt(atomicValue);
  const neg = v < 0n;
  const abs = neg ? -v : v;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const frac = abs % scale;
  const wholeStr = whole.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  let fracStr = decimals > 0 ? frac.toString().padStart(decimals, '0') : '';
  if (trimTrailing && fracStr.length > 0) {
    fracStr = fracStr.replace(/0+$/, '');
  }
  const sign = neg ? '-' : (showSign && v > 0n ? '+' : '');
  return fracStr.length > 0 ? `${sign}${wholeStr}.${fracStr}` : `${sign}${wholeStr}`;
}

export function parseDecimalToAtomic(rawStr, decimals) {
  const cleaned = String(rawStr).trim().replace(/,/g, '');
  if (!/^\d+(\.\d+)?$/.test(cleaned)) {
    throw new Error(`Invalid decimal number: "${rawStr}"`);
  }
  const [wholePart, fracPart = ''] = cleaned.split('.');
  if (fracPart.length > decimals) {
    throw new Error(`Too many decimal places (max ${decimals}): "${rawStr}"`);
  }
  const paddedFrac = fracPart.padEnd(decimals, '0');
  const scale = 10n ** BigInt(decimals);
  return BigInt(wholePart) * scale + (paddedFrac ? BigInt(paddedFrac) : 0n);
}

// ============================================================================
// Seeded Deterministic PRNG (Mulberry32)
// ============================================================================

export class SeededRng {
  constructor(seed = 20261214) {
    this.state = seed >>> 0;
  }
  nextUint32() {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return (t ^ (t >>> 14)) >>> 0;
  }
  nextFloat() {
    return this.nextUint32() / 4294967296;
  }
  nextInt(min, maxInclusive) {
    return min + Math.floor(this.nextFloat() * (maxInclusive - min + 1));
  }
}

// ============================================================================
// Tamper-Evident SHA-256 AuditBus (GCEX-V1-AUDIT-CHAIN)
// ============================================================================

export function computeAuditHash(seq, correlationId, eventType, payloadJson, prevHash) {
  const bytes = concatBytes([
    textEncoder.encode('GCEX-V1-AUDIT-CHAIN'),
    u64BE(seq),
    lenPrefixedUtf8(correlationId),
    lenPrefixedUtf8(eventType),
    lenPrefixedUtf8(payloadJson),
    textEncoder.encode(prevHash),
  ]);
  return sha256Hex(bytes);
}

export class AuditBus {
  constructor() {
    this.events = [];
    this._tamperBackup = null;
  }

  append(correlationId, eventType, payload) {
    const seq = BigInt(this.events.length + 1);
    const prevHash = this.events.length > 0
      ? this.events[this.events.length - 1].entryHash
      : GENESIS_HASH;
    const payloadJson = typeof payload === 'string'
      ? payload
      : JSON.stringify(payload, (_, val) => (typeof val === 'bigint' ? val.toString() : val));
    const entryHash = computeAuditHash(seq, correlationId, eventType, payloadJson, prevHash);
    const ev = {
      seq: Number(seq),
      correlationId,
      eventType,
      payloadJson,
      prevHash,
      entryHash,
      timestamp: new Date().toISOString(),
    };
    this.events.push(ev);
    return ev;
  }

  verifyChain() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.events.length; i++) {
      const ev = this.events[i];
      const expectedSeq = i + 1;
      if (ev.seq !== expectedSeq) {
        return { valid: false, brokenSeq: ev.seq, reason: `Expected seq ${expectedSeq}, got ${ev.seq}` };
      }
      if (ev.prevHash !== expectedPrev) {
        return { valid: false, brokenSeq: ev.seq, reason: `prevHash mismatch at seq ${ev.seq}` };
      }
      const recomputed = computeAuditHash(
        BigInt(ev.seq),
        ev.correlationId,
        ev.eventType,
        ev.payloadJson,
        ev.prevHash,
      );
      if (ev.entryHash !== recomputed) {
        return { valid: false, brokenSeq: ev.seq, reason: `entryHash mismatch at seq ${ev.seq} (payload tampered)` };
      }
      expectedPrev = ev.entryHash;
    }
    return { valid: true, brokenSeq: null, reason: null };
  }

  /**
   * Simulates an adversarial payload tamper at a target index without updating hashes.
   * Reversible via restoreTamper() so researchers can inspect detection and restore.
   */
  simulateTamper(index = Math.max(0, Math.floor(this.events.length / 2))) {
    if (this.events.length === 0) {
      throw new Error('AuditBus is empty; cannot simulate tamper');
    }
    const idx = Math.max(0, Math.min(index, this.events.length - 1));
    if (!this._tamperBackup) {
      this._tamperBackup = { idx, originalPayload: this.events[idx].payloadJson };
    }
    this.events[idx].payloadJson = this.events[idx].payloadJson + ' /* TAMPERED_ATOMIC_DELTA */';
    return this.events[idx];
  }

  restoreTamper() {
    if (!this._tamperBackup) return false;
    const { idx, originalPayload } = this._tamperBackup;
    if (this.events[idx]) {
      this.events[idx].payloadJson = originalPayload;
    }
    this._tamperBackup = null;
    return true;
  }

  isTamperedSimulated() {
    return this._tamperBackup !== null;
  }
}

// ============================================================================
// Double-Entry BigInt Ledger
// ============================================================================

export class LedgerError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export class DoubleEntryLedger {
  constructor() {
    this.accounts = new Map(); // accountId -> { accountId, asset, kind, balanceAtomic }
    this.entries = [];
    this.idempotency = new Map(); // key -> { hash, entry }
  }

  createAccount(accountId, asset, kind) {
    if (this.accounts.has(accountId)) {
      throw new LedgerError('AccountExists', `Account '${accountId}' already exists`);
    }
    const acct = { accountId, asset, kind, balanceAtomic: 0n };
    this.accounts.set(accountId, acct);
    return acct;
  }

  ensureAccount(accountId, asset, kind) {
    if (!this.accounts.has(accountId)) {
      return this.createAccount(accountId, asset, kind);
    }
    return this.accounts.get(accountId);
  }

  getBalance(accountId) {
    const acct = this.accounts.get(accountId);
    if (!acct) {
      throw new LedgerError('AccountNotFound', `Account '${accountId}' not found`);
    }
    return acct.balanceAtomic;
  }

  postEntry(idempotencyKey, correlationId, description, postings) {
    if (!Array.isArray(postings) || postings.length < 2) {
      throw new LedgerError('InvalidPostings', 'Journal entry requires at least 2 postings');
    }
    let sum = 0n;
    for (const p of postings) {
      if (typeof p.amountAtomic !== 'bigint' || p.amountAtomic === 0n) {
        throw new LedgerError('InvalidPostings', 'Posting amountAtomic must be a non-zero BigInt');
      }
      sum += p.amountAtomic;
    }
    if (sum !== 0n) {
      throw new LedgerError('UnbalancedEntry', `Unbalanced postings sum to ${sum} instead of 0n`);
    }

    // Deterministic postings hash for idempotency
    const sorted = postings
      .map((p) => `${p.accountId}:${p.amountAtomic.toString()}`)
      .sort()
      .join('|');
    const payloadHash = sha256Hex(sorted);

    if (this.idempotency.has(idempotencyKey)) {
      const prev = this.idempotency.get(idempotencyKey);
      if (prev.hash === payloadHash) {
        return prev.entry;
      }
      throw new LedgerError('IdempotencyConflict', `Idempotency key '${idempotencyKey}' reused with different postings`);
    }

    const deltas = new Map();
    let expectedAsset = null;
    for (const p of postings) {
      const acct = this.accounts.get(p.accountId);
      if (!acct) {
        throw new LedgerError('AccountNotFound', `Account '${p.accountId}' not found`);
      }
      if (expectedAsset === null) {
        expectedAsset = acct.asset;
      } else if (expectedAsset !== acct.asset) {
        throw new LedgerError('MixedAssets', `Mixed assets in single journal entry (${expectedAsset} vs ${acct.asset})`);
      }
      deltas.set(p.accountId, (deltas.get(p.accountId) ?? 0n) + p.amountAtomic);
    }

    // Atomic pre-validation of non-negative constraint on non-omnibus accounts
    for (const [accountId, delta] of deltas.entries()) {
      const acct = this.accounts.get(accountId);
      const nextBal = acct.balanceAtomic + delta;
      if (acct.kind !== AccountKind.SystemOmnibus && nextBal < 0n) {
        throw new LedgerError(
          'InsufficientBalance',
          `Insufficient balance in '${accountId}': balance=${acct.balanceAtomic}, delta=${delta}`,
        );
      }
    }

    // Commit deltas
    for (const [accountId, delta] of deltas.entries()) {
      this.accounts.get(accountId).balanceAtomic += delta;
    }

    const entry = {
      entryId: `je_${this.entries.length + 1}`,
      idempotencyKey,
      correlationId,
      description,
      asset: expectedAsset,
      postings: postings.map((p) => ({ ...p })),
      createdAt: new Date().toISOString(),
    };
    this.entries.push(entry);
    this.idempotency.set(idempotencyKey, { hash: payloadHash, entry });
    return entry;
  }

  verifyInvariants() {
    let totalBalanceSum = 0n;
    const negativeUserAccounts = [];
    for (const acct of this.accounts.values()) {
      totalBalanceSum += acct.balanceAtomic;
      if (acct.kind !== AccountKind.SystemOmnibus && acct.balanceAtomic < 0n) {
        negativeUserAccounts.push(acct.accountId);
      }
    }
    let totalPostingsSum = 0n;
    for (const entry of this.entries) {
      for (const p of entry.postings) {
        totalPostingsSum += p.amountAtomic;
      }
    }
    const conservationHolds = totalBalanceSum === 0n && totalPostingsSum === 0n;
    const nonNegativityHolds = negativeUserAccounts.length === 0;
    return {
      accountCount: this.accounts.size,
      entryCount: this.entries.length,
      totalBalanceSum,
      totalPostingsSum,
      negativeUserAccounts,
      conservationHolds,
      nonNegativityHolds,
      isGreen: conservationHolds && nonNegativityHolds,
    };
  }
}

// ============================================================================
// Pure BigInt Integer-Tick OrderBook & MatchingEngine
// ============================================================================

export class MatchingError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function computeTakerFeeAtomic(quoteAtomic, feeBps = DEFAULT_FEE_BPS) {
  const q = BigInt(quoteAtomic);
  const f = BigInt(feeBps);
  if (f < 0n || f > BPS_DENOMINATOR || q < 0n) {
    throw new MatchingError('Overflow', 'Invalid feeBps or negative quoteAtomic');
  }
  return (q * f) / BPS_DENOMINATOR;
}

export function baseAccountId(accountId) {
  return `${accountId}_BASE`;
}

export function quoteAccountId(accountId) {
  return `${accountId}_QUOTE`;
}

export const SYS_OMNIBUS_BASE_ACCOUNT = 'sys_omnibus_BASE';
export const SYS_OMNIBUS_QUOTE_ACCOUNT = 'sys_omnibus_QUOTE';
export const SYS_FEE_QUOTE_ACCOUNT = 'sys_fee_QUOTE';

function cloneBookMap(sideMap) {
  const copy = new Map();
  for (const [price, queue] of sideMap.entries()) {
    copy.set(price, queue.map((o) => ({ ...o })));
  }
  return copy;
}

export class OrderBook {
  constructor() {
    this.bids = new Map(); // priceTicks (bigint) -> Order[]
    this.asks = new Map(); // priceTicks (bigint) -> Order[]
  }

  clone() {
    const ob = new OrderBook();
    ob.bids = cloneBookMap(this.bids);
    ob.asks = cloneBookMap(this.asks);
    return ob;
  }

  _bestBidPrice() {
    let best = null;
    for (const p of this.bids.keys()) {
      if (best === null || p > best) best = p;
    }
    return best;
  }

  _bestAskPrice() {
    let best = null;
    for (const p of this.asks.keys()) {
      if (best === null || p < best) best = p;
    }
    return best;
  }

  bestBid() {
    const p = this._bestBidPrice();
    if (p === null) return null;
    const q = this.bids.get(p);
    return q && q.length > 0 ? q[0] : null;
  }

  bestAsk() {
    const p = this._bestAskPrice();
    if (p === null) return null;
    const q = this.asks.get(p);
    return q && q.length > 0 ? q[0] : null;
  }

  isUncrossed() {
    const bb = this.bestBid();
    const ba = this.bestAsk();
    if (!bb || !ba) return true;
    return bb.priceTicks < ba.priceTicks;
  }

  orderCount() {
    let cnt = 0;
    for (const q of this.bids.values()) cnt += q.length;
    for (const q of this.asks.values()) cnt += q.length;
    return cnt;
  }

  allOrders() {
    const out = [];
    for (const q of this.bids.values()) out.push(...q);
    for (const q of this.asks.values()) out.push(...q);
    return out.sort((a, b) => a.seq - b.seq);
  }

  getL2Depth(levels = 14) {
    const askPrices = [...this.asks.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const bidPrices = [...this.bids.keys()].sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));

    const asks = askPrices.slice(0, levels).map((p) => {
      const q = this.asks.get(p);
      let qty = 0n;
      for (const o of q) qty += o.qtyAtomic;
      return { priceTicks: p, qtyAtomic: qty, orderCount: q.length };
    });

    const bids = bidPrices.slice(0, levels).map((p) => {
      const q = this.bids.get(p);
      let qty = 0n;
      for (const o of q) qty += o.qtyAtomic;
      return { priceTicks: p, qtyAtomic: qty, orderCount: q.length };
    });

    return { asks, bids };
  }

  submitOrderWithPolicy(order, feeBps = DEFAULT_FEE_BPS, stp = SelfTradePolicy.CancelResting) {
    if (typeof order.priceTicks !== 'bigint' || order.priceTicks <= 0n) {
      throw new MatchingError('NonPositivePrice', 'Order priceTicks must be a positive BigInt');
    }
    if (typeof order.qtyAtomic !== 'bigint' || order.qtyAtomic <= 0n) {
      throw new MatchingError('NonPositiveQuantity', 'Order qtyAtomic must be a positive BigInt');
    }
    if (feeBps < 0n || feeBps > BPS_DENOMINATOR) {
      throw new MatchingError('Overflow', 'Invalid feeBps');
    }

    const staged = this.clone();
    const result = staged._applyOrder({ ...order }, feeBps, stp);
    this.bids = staged.bids;
    this.asks = staged.asks;
    return result;
  }

  _applyOrder(order, feeBps, stp) {
    let remainingQty = order.qtyAtomic;
    const fills = [];
    const cancelledResting = [];

    while (remainingQty > 0n) {
      const oppPrice = order.side === Side.Bid ? this._bestAskPrice() : this._bestBidPrice();
      if (oppPrice === null) break;

      const crosses = order.side === Side.Bid
        ? oppPrice <= order.priceTicks
        : oppPrice >= order.priceTicks;
      if (!crosses) break;

      const oppBook = order.side === Side.Bid ? this.asks : this.bids;
      const queue = oppBook.get(oppPrice);
      const frontMaker = queue[0];

      if (frontMaker.accountId === order.accountId) {
        if (stp === SelfTradePolicy.CancelResting) {
          const cancelled = queue.shift();
          cancelledResting.push(cancelled);
          if (queue.length === 0) {
            oppBook.delete(oppPrice);
          }
          continue;
        }
        if (stp === SelfTradePolicy.RejectTaker) {
          throw new MatchingError('SelfTradePrevented', `Self-trade prevented against resting order ${frontMaker.orderId}`);
        }
      }

      const fillQty = remainingQty < frontMaker.qtyAtomic ? remainingQty : frontMaker.qtyAtomic;
      const quoteAtomic = frontMaker.priceTicks * fillQty;
      const takerFeeAtomic = computeTakerFeeAtomic(quoteAtomic, feeBps);

      fills.push({
        makerOrderId: frontMaker.orderId,
        takerOrderId: order.orderId,
        makerAccount: frontMaker.accountId,
        takerAccount: order.accountId,
        takerSide: order.side,
        priceTicks: frontMaker.priceTicks,
        qtyAtomic: fillQty,
        quoteAtomic,
        takerFeeAtomic,
      });

      remainingQty -= fillQty;
      frontMaker.qtyAtomic -= fillQty;
      if (frontMaker.qtyAtomic === 0n) {
        queue.shift();
        if (queue.length === 0) {
          oppBook.delete(oppPrice);
        }
      }
    }

    let restingOrder = null;
    if (remainingQty > 0n && !order.ioc) {
      restingOrder = { ...order, qtyAtomic: remainingQty };
      this._insertResting(restingOrder);
    }

    return { fills, cancelledResting, restingOrder };
  }

  _insertResting(order) {
    const sideMap = order.side === Side.Bid ? this.bids : this.asks;
    let queue = sideMap.get(order.priceTicks);
    if (!queue) {
      queue = [];
      sideMap.set(order.priceTicks, queue);
    }
    if (queue.length === 0 || queue[queue.length - 1].seq <= order.seq) {
      queue.push(order);
    } else {
      const idx = queue.findIndex((o) => o.seq > order.seq);
      if (idx === -1) queue.push(order);
      else queue.splice(idx, 0, order);
    }
  }

  cancelOrder(orderId) {
    for (const sideMap of [this.bids, this.asks]) {
      for (const [price, queue] of sideMap.entries()) {
        const idx = queue.findIndex((o) => o.orderId === orderId);
        if (idx !== -1) {
          const [removed] = queue.splice(idx, 1);
          if (queue.length === 0) sideMap.delete(price);
          return removed;
        }
      }
    }
    throw new MatchingError('OrderNotFound', `Order '${orderId}' not found`);
  }
}

export function buildFillPostings(fill, takerSide) {
  const makerBase = baseAccountId(fill.makerAccount);
  const takerBase = baseAccountId(fill.takerAccount);
  const makerQuote = quoteAccountId(fill.makerAccount);
  const takerQuote = quoteAccountId(fill.takerAccount);

  if (takerSide === Side.Bid) {
    const takerDebit = fill.quoteAtomic + fill.takerFeeAtomic;
    const basePostings = [
      { accountId: makerBase, amountAtomic: -fill.qtyAtomic },
      { accountId: takerBase, amountAtomic: fill.qtyAtomic },
    ];
    const quotePostings = [
      { accountId: takerQuote, amountAtomic: -takerDebit },
      { accountId: makerQuote, amountAtomic: fill.quoteAtomic },
    ];
    if (fill.takerFeeAtomic > 0n) {
      quotePostings.push({ accountId: SYS_FEE_QUOTE_ACCOUNT, amountAtomic: fill.takerFeeAtomic });
    }
    return { basePostings, quotePostings };
  }

  const takerProceeds = fill.quoteAtomic - fill.takerFeeAtomic;
  const basePostings = [
    { accountId: takerBase, amountAtomic: -fill.qtyAtomic },
    { accountId: makerBase, amountAtomic: fill.qtyAtomic },
  ];
  const quotePostings = [{ accountId: makerQuote, amountAtomic: -fill.quoteAtomic }];
  if (takerProceeds > 0n) {
    quotePostings.push({ accountId: takerQuote, amountAtomic: takerProceeds });
  }
  if (fill.takerFeeAtomic > 0n) {
    quotePostings.push({ accountId: SYS_FEE_QUOTE_ACCOUNT, amountAtomic: fill.takerFeeAtomic });
  }
  return { basePostings, quotePostings };
}

function precheckBatchLedger(ledger, batchPostings) {
  const balances = new Map();
  for (const postings of batchPostings) {
    const stepDeltas = new Map();
    for (const p of postings) {
      if (!balances.has(p.accountId)) {
        balances.set(p.accountId, ledger.getBalance(p.accountId));
      }
      stepDeltas.set(p.accountId, (stepDeltas.get(p.accountId) ?? 0n) + p.amountAtomic);
    }
    for (const [accountId, delta] of stepDeltas.entries()) {
      const acct = ledger.accounts.get(accountId);
      const cur = balances.get(accountId);
      const next = cur + delta;
      if (acct.kind !== AccountKind.SystemOmnibus && next < 0n) {
        throw new LedgerError(
          'InsufficientBalance',
          `Insufficient balance in '${accountId}': balance=${cur}, delta=${delta}`,
        );
      }
      balances.set(accountId, next);
    }
  }
}

export class MatchingEngine {
  constructor({
    baseAsset = 'SYN_BTC',
    quoteAsset = 'SYN_USD',
    feeBps = DEFAULT_FEE_BPS,
    auditBus = new AuditBus(),
  } = {}) {
    this.baseAsset = baseAsset;
    this.quoteAsset = quoteAsset;
    this.feeBps = BigInt(feeBps);
    this.book = new OrderBook();
    this.baseLedger = new DoubleEntryLedger();
    this.quoteLedger = new DoubleEntryLedger();
    this.auditBus = auditBus;
    this.fillSeq = 0;
    this.orderSeq = 0;
    this.dustLeaked = 0n;
    this.orderHistory = [];
    this.tradeHistory = [];

    this.baseLedger.createAccount(SYS_OMNIBUS_BASE_ACCOUNT, baseAsset, AccountKind.SystemOmnibus);
    this.quoteLedger.createAccount(SYS_OMNIBUS_QUOTE_ACCOUNT, quoteAsset, AccountKind.SystemOmnibus);
    this.quoteLedger.createAccount(SYS_FEE_QUOTE_ACCOUNT, quoteAsset, AccountKind.Fee);
  }

  registerTrader(accountId) {
    this.baseLedger.ensureAccount(baseAccountId(accountId), this.baseAsset, AccountKind.User);
    this.quoteLedger.ensureAccount(quoteAccountId(accountId), this.quoteAsset, AccountKind.User);
  }

  depositBase(accountId, amountAtomic, idempotencyKey) {
    const amt = BigInt(amountAtomic);
    if (amt <= 0n) throw new MatchingError('NonPositiveQuantity', 'Deposit must be positive');
    this.registerTrader(accountId);
    const entry = this.baseLedger.postEntry(
      idempotencyKey,
      idempotencyKey,
      `synthetic ${this.baseAsset} deposit`,
      [
        { accountId: SYS_OMNIBUS_BASE_ACCOUNT, amountAtomic: -amt },
        { accountId: baseAccountId(accountId), amountAtomic: amt },
      ],
    );
    this.auditBus.append(idempotencyKey, 'DEPOSIT_BASE', {
      accountId,
      asset: this.baseAsset,
      amountAtomic: amt,
      entryId: entry.entryId,
    });
    return entry;
  }

  depositQuote(accountId, amountAtomic, idempotencyKey) {
    const amt = BigInt(amountAtomic);
    if (amt <= 0n) throw new MatchingError('NonPositiveQuantity', 'Deposit must be positive');
    this.registerTrader(accountId);
    const entry = this.quoteLedger.postEntry(
      idempotencyKey,
      idempotencyKey,
      `synthetic ${this.quoteAsset} deposit`,
      [
        { accountId: SYS_OMNIBUS_QUOTE_ACCOUNT, amountAtomic: -amt },
        { accountId: quoteAccountId(accountId), amountAtomic: amt },
      ],
    );
    this.auditBus.append(idempotencyKey, 'DEPOSIT_QUOTE', {
      accountId,
      asset: this.quoteAsset,
      amountAtomic: amt,
      entryId: entry.entryId,
    });
    return entry;
  }

  submitOrder(orderInput, stp = SelfTradePolicy.CancelResting) {
    const seq = orderInput.seq ?? ++this.orderSeq;
    const order = {
      orderId: orderInput.orderId ?? `ord_${seq}`,
      accountId: orderInput.accountId,
      side: orderInput.side,
      priceTicks: BigInt(orderInput.priceTicks),
      qtyAtomic: BigInt(orderInput.qtyAtomic),
      seq,
      ioc: Boolean(orderInput.ioc),
      createdAt: orderInput.createdAt ?? new Date().toISOString(),
    };

    const stagedBook = this.book.clone();
    const result = stagedBook.submitOrderWithPolicy(order, this.feeBps, stp);

    let nextFillSeq = this.fillSeq;
    if (result.fills.length > 0) {
      const perFill = result.fills.map((f) => ({
        fill: f,
        ...buildFillPostings(f, order.side),
      }));

      precheckBatchLedger(this.baseLedger, perFill.map((x) => x.basePostings));
      precheckBatchLedger(this.quoteLedger, perFill.map((x) => x.quotePostings));

      for (let i = 0; i < perFill.length; i++) {
        const { fill, basePostings, quotePostings } = perFill[i];
        nextFillSeq += 1;
        const corr = `corr-${fill.takerOrderId}-${i}`;
        const baseKey = `fill-base-${nextFillSeq}-${fill.makerOrderId}-${fill.takerOrderId}`;
        const quoteKey = `fill-quote-${nextFillSeq}-${fill.makerOrderId}-${fill.takerOrderId}`;

        // Verify zero dust on every single posting batch
        let bSum = 0n;
        for (const p of basePostings) bSum += p.amountAtomic;
        let qSum = 0n;
        for (const p of quotePostings) qSum += p.amountAtomic;
        this.dustLeaked += (bSum < 0n ? -bSum : bSum) + (qSum < 0n ? -qSum : qSum);

        this.baseLedger.postEntry(
          baseKey,
          corr,
          `match fill base ${fill.makerOrderId} -> ${fill.takerOrderId}`,
          basePostings,
        );
        this.quoteLedger.postEntry(
          quoteKey,
          corr,
          `match fill quote ${fill.makerOrderId} -> ${fill.takerOrderId}`,
          quotePostings,
        );

        const tradeRecord = {
          fillSeq: nextFillSeq,
          ...fill,
          timestamp: new Date().toISOString(),
        };
        this.tradeHistory.unshift(tradeRecord);
        if (this.tradeHistory.length > 200) this.tradeHistory.pop();

        this.auditBus.append(corr, 'MATCH_FILL_SETTLED', {
          fillSeq: nextFillSeq,
          makerOrderId: fill.makerOrderId,
          takerOrderId: fill.takerOrderId,
          priceTicks: fill.priceTicks,
          qtyAtomic: fill.qtyAtomic,
          quoteAtomic: fill.quoteAtomic,
          takerFeeAtomic: fill.takerFeeAtomic,
        });
      }
    }

    this.fillSeq = nextFillSeq;
    this.book = stagedBook;

    const filledQty = result.fills.reduce((acc, f) => acc + f.qtyAtomic, 0n);
    const status = filledQty === order.qtyAtomic
      ? 'Filled'
      : filledQty > 0n
        ? (result.restingOrder ? 'PartiallyFilled' : 'PartialIOC')
        : (result.restingOrder ? 'Open' : 'Expired');

    this.orderHistory.unshift({
      orderId: order.orderId,
      accountId: order.accountId,
      side: order.side,
      priceTicks: order.priceTicks,
      qtyAtomic: order.qtyAtomic,
      filledQtyAtomic: filledQty,
      status,
      stp,
      cancelledRestingCount: result.cancelledResting.length,
      timestamp: order.createdAt,
    });
    if (this.orderHistory.length > 200) this.orderHistory.pop();

    if (result.cancelledResting.length > 0) {
      for (const c of result.cancelledResting) {
        const hist = this.orderHistory.find((h) => h.orderId === c.orderId);
        if (hist) hist.status = 'CancelledSTP';
      }
    }

    return result;
  }

  cancelOrder(orderId) {
    const removed = this.book.cancelOrder(orderId);
    const hist = this.orderHistory.find((h) => h.orderId === orderId);
    if (hist) hist.status = 'Cancelled';
    this.auditBus.append(`cancel-${orderId}`, 'ORDER_CANCELLED', {
      orderId: removed.orderId,
      accountId: removed.accountId,
      remainingQtyAtomic: removed.qtyAtomic,
    });
    return removed;
  }
}

// ============================================================================
// FROST 2-of-3 Custody & Withdrawal Policy Engine
// ============================================================================

export class CustodyError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export function canonicalWithdrawalBytes(intent) {
  return concatBytes([
    textEncoder.encode('GCEX-V1-WITHDRAWAL-INTENT'),
    lenPrefixedUtf8(intent.intentId),
    lenPrefixedUtf8(intent.accountId),
    lenPrefixedUtf8(intent.asset),
    i128BE(intent.amountAtomic),
    lenPrefixedUtf8(intent.destination),
    u64BE(intent.nonce),
  ]);
}

export function withdrawalDigestHex(intent) {
  return sha256Hex(canonicalWithdrawalBytes(intent));
}

export const DEFAULT_APPROVERS = Object.freeze(['ops_alice', 'ops_bob', 'ops_carol']);
export const DEFAULT_ALLOWLIST = Object.freeze([
  'syn_cold_vault_01',
  'syn_cold_vault_02',
  'syn_custody_warm_01',
]);

export class FrostCustodyEngine {
  constructor({
    ledger,
    auditBus,
    asset = 'SYN_BTC',
    allowedDestinations = DEFAULT_ALLOWLIST,
    authorizedApprovers = DEFAULT_APPROVERS,
    minApprovals = 2,
    velocityCapAtomic = 50_000n,
    velocityWindowMs = 24 * 60 * 60 * 1000,
    seed = 20261214,
  }) {
    this.ledger = ledger;
    this.auditBus = auditBus;
    this.asset = asset;
    this.escrowAccountId = `escrow_withdraw_${asset}`;
    this.ledger.ensureAccount(this.escrowAccountId, asset, AccountKind.Escrow);

    this.allowedDestinations = new Set(allowedDestinations);
    this.authorizedApprovers = new Set(authorizedApprovers);
    this.minApprovals = minApprovals;
    this.velocityCapAtomic = BigInt(velocityCapAtomic);
    this.velocityWindowMs = velocityWindowMs;

    this.rng = new SeededRng(seed);
    this.groupPublicKeyHex = sha256Hex(`GCEX-SYNTH-FROST-GROUP-PK:${seed}`);

    this.records = new Map(); // intentId -> record
    this.usedAccountNonces = new Set();
    this.velocityLog = []; // { intentId, tsMs, amountAtomic }

    // Single-use Round 1 -> Round 2 nonce store (H-002 consume-on-sign)
    this.activeNonces = new Map(); // sessionId -> { signers, commitments, digestHex }
    this.consumedSessions = new Set();
  }

  getVelocityStatus(nowMs = Date.now()) {
    const cutoff = nowMs - this.velocityWindowMs;
    this.velocityLog = this.velocityLog.filter((v) => v.tsMs >= cutoff);
    let used = 0n;
    for (const v of this.velocityLog) used += v.amountAtomic;
    const remaining = this.velocityCapAtomic > used ? this.velocityCapAtomic - used : 0n;
    return { used, cap: this.velocityCapAtomic, remaining };
  }

  submitWithdrawalIntent(intentInput, nowMs = Date.now()) {
    const intent = {
      intentId: intentInput.intentId,
      accountId: intentInput.accountId,
      asset: intentInput.asset ?? this.asset,
      amountAtomic: BigInt(intentInput.amountAtomic),
      destination: intentInput.destination,
      nonce: BigInt(intentInput.nonce),
    };

    if (intent.amountAtomic <= 0n) {
      throw new CustodyError('NonPositiveAmount', `Amount must be positive, got ${intent.amountAtomic}`);
    }
    if (!this.allowedDestinations.has(intent.destination)) {
      this.auditBus.append(`wd-${intent.intentId}`, 'WITHDRAWAL_POLICY_REJECTED', {
        intentId: intent.intentId,
        reason: 'DestinationNotAllowed',
        destination: intent.destination,
      });
      throw new CustodyError(
        'DestinationNotAllowed',
        `Destination '${intent.destination}' is not on the synthetic custody allowlist`,
      );
    }

    const nonceKey = `${intent.accountId}:${intent.nonce.toString()}`;
    if (this.records.has(intent.intentId) || this.usedAccountNonces.has(nonceKey)) {
      throw new CustodyError(
        'ReplayDetected',
        `Replay rejected: intentId '${intent.intentId}' or nonce (${nonceKey}) already used`,
      );
    }

    const vel = this.getVelocityStatus(nowMs);
    if (intent.amountAtomic > vel.remaining) {
      this.auditBus.append(`wd-${intent.intentId}`, 'WITHDRAWAL_VELOCITY_REJECTED', {
        intentId: intent.intentId,
        requestedAtomic: intent.amountAtomic,
        remainingAtomic: vel.remaining,
      });
      throw new CustodyError(
        'VelocityCapExceeded',
        `24h velocity cap exceeded: requested ${intent.amountAtomic}, remaining ${vel.remaining}`,
      );
    }

    // Reserve velocity + nonce atomically before ledger escrow lock
    this.velocityLog.push({ intentId: intent.intentId, tsMs: nowMs, amountAtomic: intent.amountAtomic });
    this.usedAccountNonces.add(nonceKey);

    const canonicalBytes = canonicalWithdrawalBytes(intent);
    const digestHex = sha256Hex(canonicalBytes);
    const record = {
      intent,
      canonicalHex: bytesToHex(canonicalBytes),
      digestHex,
      status: IntentStatus.Pending,
      approvers: new Set(),
      escrowEntryId: null,
      sessionId: `frost_sess_${intent.intentId}`,
      round1Commitments: null,
      receipt: null,
      createdAt: new Date(nowMs).toISOString(),
    };
    this.records.set(intent.intentId, record);

    // Attempt ledger escrow lock; rollback velocity & nonce if user has insufficient balance
    const userBaseAcct = baseAccountId(intent.accountId);
    try {
      const entry = this.ledger.postEntry(
        `escrow-lock-${intent.intentId}`,
        `wd-${intent.intentId}`,
        `lock withdrawal ${intent.intentId}`,
        [
          { accountId: userBaseAcct, amountAtomic: -intent.amountAtomic },
          { accountId: this.escrowAccountId, amountAtomic: intent.amountAtomic },
        ],
      );
      record.escrowEntryId = entry.entryId;
      this.auditBus.append(`wd-${intent.intentId}`, 'WITHDRAWAL_ESCROW_LOCKED', {
        intentId: intent.intentId,
        digestHex,
        escrowEntryId: entry.entryId,
        amountAtomic: intent.amountAtomic,
      });
      return record;
    } catch (err) {
      // Roll back unfunded intent so velocity cap and nonce are not leaked
      this.records.delete(intent.intentId);
      this.usedAccountNonces.delete(nonceKey);
      this.velocityLog = this.velocityLog.filter((v) => v.intentId !== intent.intentId);
      this.auditBus.append(`wd-${intent.intentId}`, 'WITHDRAWAL_ESCROW_FAILED_ROLLED_BACK', {
        intentId: intent.intentId,
        rolledBack: true,
        reason: err.message,
      });
      throw new CustodyError('EscrowLockFailed', `Escrow lock failed (rolled back): ${err.message}`);
    }
  }

  approveIntent(intentId, approver) {
    if (!this.authorizedApprovers.has(approver)) {
      throw new CustodyError('UnauthorizedApprover', `Approver '${approver}' is not authorized`);
    }
    const record = this.records.get(intentId);
    if (!record) {
      throw new CustodyError('IntentNotFound', `Intent '${intentId}' not found`);
    }
    if (!record.escrowEntryId) {
      throw new CustodyError('MissingEscrow', `Intent '${intentId}' lacks ledger escrow backing`);
    }
    if (record.status !== IntentStatus.Pending) {
      throw new CustodyError('InvalidState', `Intent '${intentId}' is in state ${record.status}`);
    }
    if (record.approvers.has(approver)) {
      throw new CustodyError('DuplicateApproval', `'${approver}' already approved '${intentId}'`);
    }

    record.approvers.add(approver);
    if (record.approvers.size >= this.minApprovals) {
      record.status = IntentStatus.Approved;
    }
    this.auditBus.append(`wd-${intentId}`, 'WITHDRAWAL_APPROVED_VOTE', {
      intentId,
      approver,
      approvals: [...record.approvers],
      status: record.status,
    });
    return record;
  }

  round1Commit(intentId, signers = null) {
    const record = this.records.get(intentId);
    if (!record) throw new CustodyError('IntentNotFound', `Intent '${intentId}' not found`);
    if (record.status !== IntentStatus.Approved) {
      throw new CustodyError('InvalidState', `Round 1 requires Approved state, got ${record.status}`);
    }
    if (this.consumedSessions.has(record.sessionId) || this.activeNonces.has(record.sessionId)) {
      throw new CustodyError('DuplicateSessionId', `Session '${record.sessionId}' already initialized or consumed`);
    }

    const chosenSigners = signers ?? [...record.approvers].slice(0, this.minApprovals);
    const uniqueSigners = [...new Set(chosenSigners)];
    if (uniqueSigners.length < this.minApprovals) {
      throw new CustodyError('SubThreshold', `Need at least ${this.minApprovals} unique signers`);
    }
    for (const s of uniqueSigners) {
      if (!this.authorizedApprovers.has(s)) {
        throw new CustodyError('UnauthorizedApprover', `Unknown signer '${s}'`);
      }
    }

    const commitments = {};
    const secretNonces = {};
    for (const s of uniqueSigners) {
      const salt = `${this.rng.nextUint32()}:${this.rng.nextUint32()}`;
      const hidingNonce = sha256Hex(`hiding:${record.sessionId}:${s}:${salt}`);
      const bindingNonce = sha256Hex(`binding:${record.sessionId}:${s}:${salt}`);
      secretNonces[s] = { hidingNonce, bindingNonce };
      commitments[s] = {
        hidingCommitment: sha256Hex(`G*${hidingNonce}`),
        bindingCommitment: sha256Hex(`G*${bindingNonce}`),
      };
    }

    this.activeNonces.set(record.sessionId, {
      signers: uniqueSigners,
      secretNonces,
      commitments,
      digestHex: record.digestHex,
    });
    record.round1Commitments = commitments;
    record.status = IntentStatus.Committed;

    this.auditBus.append(`wd-${intentId}`, 'FROST_ROUND1_COMMITTED', {
      intentId,
      sessionId: record.sessionId,
      signers: uniqueSigners,
      commitments,
    });
    return record;
  }

  round2Sign(intentId) {
    const record = this.records.get(intentId);
    if (!record) throw new CustodyError('IntentNotFound', `Intent '${intentId}' not found`);

    // Consume-on-sign invariant check: reject immediately if already consumed or missing
    const sessionState = this.activeNonces.get(record.sessionId);
    if (!sessionState || this.consumedSessions.has(record.sessionId)) {
      this.auditBus.append(`wd-${intentId}`, 'FROST_NONCE_REUSE_REJECTED', {
        intentId,
        sessionId: record.sessionId,
        reason: 'NonceAlreadyConsumedOrMissing',
      });
      throw new CustodyError(
        'NonceAlreadyConsumedOrMissing',
        `Single-use nonce for session '${record.sessionId}' was already consumed or missing`,
      );
    }

    if (record.status !== IntentStatus.Committed) {
      throw new CustodyError('InvalidState', `Round 2 requires Committed state, got ${record.status}`);
    }

    // Consume nonce BEFORE producing signature shares (fail-closed single-use)
    this.activeNonces.delete(record.sessionId);
    this.consumedSessions.add(record.sessionId);

    // Verify commitments match Round 1
    const shares = {};
    for (const s of sessionState.signers) {
      const sec = sessionState.secretNonces[s];
      const expectedH = sha256Hex(`G*${sec.hidingNonce}`);
      const expectedB = sha256Hex(`G*${sec.bindingNonce}`);
      const comm = sessionState.commitments[s];
      if (comm.hidingCommitment !== expectedH || comm.bindingCommitment !== expectedB) {
        throw new CustodyError('CommitmentMismatch', `Commitment mismatch for signer ${s}`);
      }
      shares[s] = sha256Hex(
        `FROST-SHARE:${record.digestHex}:${sec.hidingNonce}:${sec.bindingNonce}:${this.groupPublicKeyHex}`,
      );
    }

    const aggregatedSigHex = sha256Hex(
      `GCEX-SYNTH-FROST-SIG:${record.digestHex}:${sessionState.signers.map((s) => shares[s]).join(':')}`,
    );

    record.status = IntentStatus.Signed;
    record.receipt = {
      intentId: record.intent.intentId,
      sessionId: record.sessionId,
      intentDigestHex: record.digestHex,
      groupPublicKeyHex: this.groupPublicKeyHex,
      signatureHex: aggregatedSigHex,
      signers: [...sessionState.signers],
      shares,
      signedAt: new Date().toISOString(),
    };

    this.auditBus.append(`wd-${intentId}`, 'WITHDRAWAL_FROST_SIGNED', {
      intentId,
      sessionId: record.sessionId,
      intentDigestHex: record.digestHex,
      signatureHex: aggregatedSigHex,
      signers: sessionState.signers,
    });
    return record.receipt;
  }

  broadcastSimulated(intentId) {
    const record = this.records.get(intentId);
    if (!record) throw new CustodyError('IntentNotFound', `Intent '${intentId}' not found`);
    if (record.status !== IntentStatus.Signed) {
      throw new CustodyError('InvalidState', `Broadcast requires Signed state, got ${record.status}`);
    }

    // Release from escrow to SystemOmnibus (simulated external settlement)
    const entry = this.ledger.postEntry(
      `broadcast-settle-${intentId}`,
      `wd-${intentId}`,
      `simulated external withdrawal settlement ${intentId}`,
      [
        { accountId: this.escrowAccountId, amountAtomic: -record.intent.amountAtomic },
        { accountId: SYS_OMNIBUS_BASE_ACCOUNT, amountAtomic: record.intent.amountAtomic },
      ],
    );
    record.status = IntentStatus.BroadcastSimulated;
    record.settlementEntryId = entry.entryId;

    this.auditBus.append(`wd-${intentId}`, 'WITHDRAWAL_BROADCAST_SIMULATED', {
      intentId,
      settlementEntryId: entry.entryId,
      destination: record.intent.destination,
      amountAtomic: record.intent.amountAtomic,
    });
    return record;
  }
}

// ============================================================================
// Loopback URL Guard (127.0.0.1 / localhost / ::1 only)
// ============================================================================

export function validateLoopbackUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: '${rawUrl}'`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol '${parsed.protocol}'`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
  if (!isLoopback) {
    throw new Error(`SECURITY.md boundary: non-loopback host '${host}' rejected (strictly 127.0.0.1 / localhost / [::1])`);
  }
  return parsed.toString().replace(/\/$/, '');
}
