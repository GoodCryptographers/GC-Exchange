/**
 * Standalone Node.js ESM Verification Suite for GC-EXCHANGE Web Engine
 * Run with: node GC-Exchange/web/tests/verify_engine.mjs
 */

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import {
  AuditBus,
  DEFAULT_ALLOWLIST,
  DEFAULT_FEE_BPS,
  FrostCustodyEngine,
  IntentStatus,
  MatchingEngine,
  SelfTradePolicy,
  Side,
  SYS_FEE_QUOTE_ACCOUNT,
  baseAccountId,
  computeTakerFeeAtomic,
  quoteAccountId,
  sha256Hex,
  validateLoopbackUrl,
  withdrawalDigestHex,
} from '../js/engine.js';

let passed = 0;

function test(name, fn) {
  fn();
  passed += 1;
  console.log(`PASS: ${name}`);
}

// 1. Synchronous Pure-JS SHA-256 parity with Node crypto
test('Pure-JS SHA-256 matches Node crypto across vectors', () => {
  const vectors = [
    '',
    'abc',
    'GCEX-V1-AUDIT-CHAIN',
    'GCEX-V1-WITHDRAWAL-INTENT:SYN_BTC:utf8-✓',
    'a'.repeat(128),
  ];
  for (const v of vectors) {
    const expected = createHash('sha256').update(v, 'utf8').digest('hex');
    assert.equal(sha256Hex(v), expected, `SHA-256 mismatch on "${v}"`);
  }
});

// 2. Zero-dust BigInt matching & 17 bps fee conservation across multi-fill matches
test('Zero-dust BigInt matching & 17 bps fee conservation across multi-fill matches', () => {
  const engine = new MatchingEngine({ feeBps: DEFAULT_FEE_BPS });
  engine.depositBase('maker_a', 50_000n, 'dep-ma-base');
  engine.depositBase('maker_b', 50_000n, 'dep-mb-base');
  engine.depositQuote('maker_a', 1_000_000_000n, 'dep-ma-quote');
  engine.depositQuote('maker_b', 1_000_000_000n, 'dep-mb-quote');
  engine.depositQuote('taker_x', 50_000_000_000n, 'dep-tx-quote');
  engine.depositBase('taker_x', 20_000n, 'dep-tx-base');

  // Rest two asks at different price ticks (FIFO + Price priority)
  engine.submitOrder({
    orderId: 'ask-1',
    accountId: 'maker_a',
    side: Side.Ask,
    priceTicks: 900_000n,
    qtyAtomic: 3_000n,
    seq: 1,
  });
  engine.submitOrder({
    orderId: 'ask-2',
    accountId: 'maker_b',
    side: Side.Ask,
    priceTicks: 905_000n,
    qtyAtomic: 7_000n,
    seq: 2,
  });

  // Incoming Bid sweeps both resting asks + rests remainder
  const res = engine.submitOrder({
    orderId: 'bid-sweep',
    accountId: 'taker_x',
    side: Side.Bid,
    priceTicks: 910_000n,
    qtyAtomic: 12_500n,
    seq: 3,
  });

  assert.equal(res.fills.length, 2);
  assert.equal(res.fills[0].makerOrderId, 'ask-1');
  assert.equal(res.fills[0].qtyAtomic, 3_000n);
  assert.equal(res.fills[1].makerOrderId, 'ask-2');
  assert.equal(res.fills[1].qtyAtomic, 7_000n);
  assert.ok(res.restingOrder);
  assert.equal(res.restingOrder.qtyAtomic, 2_500n);

  // Verify exact 17 bps fee rounding
  const expectedFee0 = computeTakerFeeAtomic(900_000n * 3_000n, 17n);
  const expectedFee1 = computeTakerFeeAtomic(905_000n * 7_000n, 17n);
  assert.equal(res.fills[0].takerFeeAtomic, expectedFee0);
  assert.equal(res.fills[1].takerFeeAtomic, expectedFee1);
  assert.equal(
    engine.quoteLedger.getBalance(SYS_FEE_QUOTE_ACCOUNT),
    expectedFee0 + expectedFee1,
  );

  // Also test Ask taker hitting resting bid
  const sellRes = engine.submitOrder({
    orderId: 'ask-hit-bid',
    accountId: 'maker_a',
    side: Side.Ask,
    priceTicks: 910_000n,
    qtyAtomic: 1_000n,
    seq: 4,
  });
  assert.equal(sellRes.fills.length, 1);
  const expectedFee2 = computeTakerFeeAtomic(910_000n * 1_000n, 17n);
  assert.equal(sellRes.fills[0].takerFeeAtomic, expectedFee2);

  // Check zero dust & conservation invariants on both ledgers
  const baseInv = engine.baseLedger.verifyInvariants();
  const quoteInv = engine.quoteLedger.verifyInvariants();
  assert.equal(engine.dustLeaked, 0n);
  assert.equal(baseInv.isGreen, true);
  assert.equal(quoteInv.isGreen, true);
  assert.equal(baseInv.totalBalanceSum, 0n);
  assert.equal(quoteInv.totalBalanceSum, 0n);
  assert.equal(engine.book.isUncrossed(), true);
});

// 3. Self-trade prevention (CancelResting vs RejectTaker)
test('Self-trade prevention CancelResting vs RejectTaker', () => {
  const engine = new MatchingEngine({ feeBps: DEFAULT_FEE_BPS });
  engine.depositBase('alice', 100_000n, 'dep-a-base');
  engine.depositQuote('alice', 100_000_000_000n, 'dep-a-quote');
  engine.depositBase('bob', 100_000n, 'dep-b-base');

  engine.submitOrder({
    orderId: 'a-ask-1',
    accountId: 'alice',
    side: Side.Ask,
    priceTicks: 100_000n,
    qtyAtomic: 500n,
    seq: 1,
  });
  engine.submitOrder({
    orderId: 'b-ask-2',
    accountId: 'bob',
    side: Side.Ask,
    priceTicks: 100_000n,
    qtyAtomic: 400n,
    seq: 2,
  });

  // RejectTaker must fail atomically and preserve a-ask-1 on the book
  assert.throws(
    () =>
      engine.submitOrder(
        {
          orderId: 'a-bid-reject',
          accountId: 'alice',
          side: Side.Bid,
          priceTicks: 100_000n,
          qtyAtomic: 600n,
          seq: 3,
        },
        SelfTradePolicy.RejectTaker,
      ),
    (err) => err.code === 'SelfTradePrevented',
  );
  assert.equal(engine.book.orderCount(), 2);
  assert.equal(engine.book.bestAsk().orderId, 'a-ask-1');

  // CancelResting must cancel Alice's resting ask and match Bob's ask
  const res = engine.submitOrder(
    {
      orderId: 'a-bid-cancel-resting',
      accountId: 'alice',
      side: Side.Bid,
      priceTicks: 100_000n,
      qtyAtomic: 600n,
      seq: 4,
    },
    SelfTradePolicy.CancelResting,
  );
  assert.equal(res.cancelledResting.length, 1);
  assert.equal(res.cancelledResting[0].orderId, 'a-ask-1');
  assert.equal(res.fills.length, 1);
  assert.equal(res.fills[0].makerAccount, 'bob');
  assert.equal(res.fills[0].qtyAtomic, 400n);
  assert.equal(res.restingOrder.qtyAtomic, 200n);
});

// 4. Escrow lock + 2-of-3 FROST consume-on-sign + allowlist/velocity/unfunded rollback
test('FROST 2-of-3 custody ceremony, anti-reuse, allowlist, velocity cap & unfunded rollback', () => {
  const auditBus = new AuditBus();
  const engine = new MatchingEngine({ feeBps: DEFAULT_FEE_BPS, auditBus });
  engine.depositBase('trader_01', 20_000n, 'dep-t1-base');

  const custody = new FrostCustodyEngine({
    ledger: engine.baseLedger,
    auditBus,
    asset: 'SYN_BTC',
    velocityCapAtomic: 15_000n,
  });

  // 4a. Non-allowlisted destination rejected
  assert.throws(
    () =>
      custody.submitWithdrawalIntent({
        intentId: 'wd-bad-dest',
        accountId: 'trader_01',
        asset: 'SYN_BTC',
        amountAtomic: 1_000n,
        destination: 'ext_attacker_wallet',
        nonce: 1n,
      }),
    (err) => err.code === 'DestinationNotAllowed',
  );

  // 4b. Unfunded intent (> balance, within velocity cap if balance < cap, or test with trader_02 having 1000n)
  engine.depositBase('trader_02', 1_000n, 'dep-t2-base');
  assert.throws(
    () =>
      custody.submitWithdrawalIntent({
        intentId: 'wd-unfunded',
        accountId: 'trader_02',
        asset: 'SYN_BTC',
        amountAtomic: 5_000n,
        destination: DEFAULT_ALLOWLIST[0],
        nonce: 1n,
      }),
    (err) => err.code === 'EscrowLockFailed',
  );
  // Verify rollback freed velocity cap and nonce (trader_02 can retry nonce 1n after funding!)
  assert.equal(custody.getVelocityStatus().used, 0n);
  engine.depositBase('trader_02', 5_000n, 'dep-t2-topup');
  const fundedRetry = custody.submitWithdrawalIntent({
    intentId: 'wd-unfunded',
    accountId: 'trader_02',
    asset: 'SYN_BTC',
    amountAtomic: 5_000n,
    destination: DEFAULT_ALLOWLIST[0],
    nonce: 1n,
  });
  assert.equal(fundedRetry.status, IntentStatus.Pending);

  // 4c. Velocity cap rejection (remaining is 15_000 - 5_000 = 10_000)
  assert.throws(
    () =>
      custody.submitWithdrawalIntent({
        intentId: 'wd-over-vel',
        accountId: 'trader_01',
        asset: 'SYN_BTC',
        amountAtomic: 10_001n,
        destination: DEFAULT_ALLOWLIST[0],
        nonce: 1n,
      }),
    (err) => err.code === 'VelocityCapExceeded',
  );

  // 4d. Full 2-of-3 FROST ceremony + consume-on-sign + broadcast
  const rec = custody.submitWithdrawalIntent({
    intentId: 'wd-ok-1',
    accountId: 'trader_01',
    asset: 'SYN_BTC',
    amountAtomic: 8_000n,
    destination: DEFAULT_ALLOWLIST[1],
    nonce: 1n,
  });
  assert.equal(rec.digestHex, withdrawalDigestHex(rec.intent));
  assert.equal(engine.baseLedger.getBalance(baseAccountId('trader_01')), 12_000n);
  assert.equal(engine.baseLedger.getBalance(custody.escrowAccountId), 13_000n); // 5_000 + 8_000

  // 1st approval -> still Pending; duplicate approval rejected
  custody.approveIntent('wd-ok-1', 'ops_alice');
  assert.equal(rec.status, IntentStatus.Pending);
  assert.throws(
    () => custody.approveIntent('wd-ok-1', 'ops_alice'),
    (err) => err.code === 'DuplicateApproval',
  );

  // 2nd approval -> Approved
  custody.approveIntent('wd-ok-1', 'ops_bob');
  assert.equal(rec.status, IntentStatus.Approved);

  // Round 1 commit & Round 2 sign
  custody.round1Commit('wd-ok-1');
  assert.equal(rec.status, IntentStatus.Committed);
  const receipt = custody.round2Sign('wd-ok-1');
  assert.equal(rec.status, IntentStatus.Signed);
  assert.equal(receipt.intentDigestHex, rec.digestHex);

  // Attempting Round 2 again MUST fail with NonceAlreadyConsumedOrMissing
  assert.throws(
    () => custody.round2Sign('wd-ok-1'),
    (err) => err.code === 'NonceAlreadyConsumedOrMissing',
  );

  // Broadcast simulated releases escrow to omnibus while preserving sum == 0n
  custody.broadcastSimulated('wd-ok-1');
  assert.equal(rec.status, IntentStatus.BroadcastSimulated);
  assert.equal(engine.baseLedger.getBalance(custody.escrowAccountId), 5_000n);
  assert.equal(engine.baseLedger.verifyInvariants().isGreen, true);
});

// 5. Deterministic SHA-256 AuditBus verification & tamper detection
test('Deterministic SHA-256 AuditBus verification and tamper detection', () => {
  const bus = new AuditBus();
  bus.append('corr-1', 'ORDER_SUBMITTED', { orderId: 'o1', qty: 100n });
  bus.append('corr-2', 'MATCH_FILL_SETTLED', { fillSeq: 1, fee: 17n });
  bus.append('corr-3', 'WITHDRAWAL_FROST_SIGNED', { intentId: 'wd-1' });

  const initial = bus.verifyChain();
  assert.equal(initial.valid, true);
  assert.equal(initial.brokenSeq, null);

  // Tamper with middle event payload
  bus.simulateTamper(1);
  const tampered = bus.verifyChain();
  assert.equal(tampered.valid, false);
  assert.equal(tampered.brokenSeq, 2);

  // Restore original payload
  assert.equal(bus.restoreTamper(), true);
  const restored = bus.verifyChain();
  assert.equal(restored.valid, true);
});

// 6. Loopback URL guard rejects non-loopback hosts
test('Loopback URL guard accepts loopback and rejects remote hosts', () => {
  assert.equal(validateLoopbackUrl('http://127.0.0.1:8088/'), 'http://127.0.0.1:8088');
  assert.equal(validateLoopbackUrl('http://localhost:8088'), 'http://localhost:8088');
  assert.equal(validateLoopbackUrl('http://[::1]:8088'), 'http://[::1]:8088');
  assert.throws(() => validateLoopbackUrl('http://0.0.0.0:8088'));
  assert.throws(() => validateLoopbackUrl('https://evil.example.com'));
  assert.throws(() => validateLoopbackUrl('http://192.168.1.42:8088'));
});

console.log(`\nAll ${passed} GC-EXCHANGE Web Engine verification checks passed.`);
