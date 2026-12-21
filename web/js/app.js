/**
 * GC-EXCHANGE Interactive Terminal Controller
 *
 * Strictly isolated synthetic laboratory UI — zero real funds, zero real keys, zero external CDNs.
 */

import {
  AuditBus,
  DEFAULT_ALLOWLIST,
  DEFAULT_APPROVERS,
  DEFAULT_FEE_BPS,
  FrostCustodyEngine,
  IntentStatus,
  MARKET_PAIRS,
  MatchingEngine,
  SeededRng,
  SelfTradePolicy,
  Side,
  baseAccountId,
  canonicalWithdrawalBytes,
  bytesToHex,
  computeTakerFeeAtomic,
  formatScaled,
  parseDecimalToAtomic,
  quoteAccountId,
  sha256Hex,
  validateLoopbackUrl,
} from './engine.js';
import { ChartRenderer } from './charts.js';
import { LoopbackApiClient } from './api_client.js';

const DEFAULT_SEED = 20261214;
const TRADER_ID = 'trader_01';
const MAKER_A = 'mm_alpha';
const MAKER_B = 'mm_beta';

const TIMEFRAME_SECONDS = {
  '1m': 60,
  '5m': 300,
  '15m': 900,
  '1H': 3600,
  '4H': 14400,
};

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatTimeHMS(isoOrDate) {
  const d = typeof isoOrDate === 'string' ? new Date(isoOrDate) : isoOrDate;
  return d.toTimeString().slice(0, 8);
}

function formatBarLabel(tsSec, tf) {
  const d = new Date(tsSec * 1000);
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  if (tf === '4H') {
    const mon = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${mon}/${day} ${hh}:00`;
  }
  return `${hh}:${mm}`;
}

// ============================================================================
// Market State Initialization (Seeded Deterministic)
// ============================================================================

class MarketContext {
  constructor(pairSymbol, seed, sharedAuditBus) {
    this.spec = MARKET_PAIRS[pairSymbol];
    this.rng = new SeededRng(seed);
    this.auditBus = sharedAuditBus;
    this.engine = new MatchingEngine({
      baseAsset: this.spec.baseAsset,
      quoteAsset: this.spec.quoteAsset,
      feeBps: DEFAULT_FEE_BPS,
      auditBus: this.auditBus,
    });
    this.custody = new FrostCustodyEngine({
      ledger: this.engine.baseLedger,
      auditBus: this.auditBus,
      asset: this.spec.baseAsset,
      velocityCapAtomic: this.spec.velocityCapAtomic,
      seed,
    });

    this.candlesByTf = {};
    this.lastPriceTicks = this.spec.initialPriceTicks;
    this.open24hTicks = this.spec.initialPriceTicks;
    this.high24hTicks = this.spec.initialPriceTicks;
    this.low24hTicks = this.spec.initialPriceTicks;
    this.vol24hAtomic = 0n;
    this.mmTickCounter = 0;

    this._seedAccounts();
    this._seedOrderBook();
    this._seedCandles();
  }

  _seedAccounts() {
    const baseDeposit = 25n * this.spec.baseScale; // 25.0000 BASE
    const quoteDeposit = 2_500_000n * this.spec.quoteScale; // $2,500,000.00 SYN_USD
    const mmBase = 500n * this.spec.baseScale;
    const mmQuote = 25_000_000n * this.spec.quoteScale;

    this.engine.depositBase(TRADER_ID, baseDeposit, `init-base-${this.spec.baseAsset}-${TRADER_ID}`);
    this.engine.depositQuote(TRADER_ID, quoteDeposit, `init-quote-${this.spec.baseAsset}-${TRADER_ID}`);
    this.engine.depositBase(MAKER_A, mmBase, `init-base-${this.spec.baseAsset}-${MAKER_A}`);
    this.engine.depositQuote(MAKER_A, mmQuote, `init-quote-${this.spec.baseAsset}-${MAKER_A}`);
    this.engine.depositBase(MAKER_B, mmBase, `init-base-${this.spec.baseAsset}-${MAKER_B}`);
    this.engine.depositQuote(MAKER_B, mmQuote, `init-quote-${this.spec.baseAsset}-${MAKER_B}`);
  }

  _seedOrderBook() {
    const mid = this.spec.initialPriceTicks;
    const step = this.spec.tickStep;
    const lot = this.spec.lotStep;

    // 14 resting ask levels above mid and 14 resting bid levels below mid
    for (let i = 1; i <= 14; i++) {
      const offset = BigInt(i) * step;
      const askQty = lot * BigInt(this.rng.nextInt(3, 18));
      const bidQty = lot * BigInt(this.rng.nextInt(3, 18));
      const makerAsk = i % 2 === 0 ? MAKER_A : MAKER_B;
      const makerBid = i % 2 === 0 ? MAKER_B : MAKER_A;

      this.engine.submitOrder({
        accountId: makerAsk,
        side: Side.Ask,
        priceTicks: mid + offset,
        qtyAtomic: askQty,
      });
      this.engine.submitOrder({
        accountId: makerBid,
        side: Side.Bid,
        priceTicks: mid - offset,
        qtyAtomic: bidQty,
      });
    }

    // Execute 4 deterministic initial cross-fills so trade tape & ticker start populated
    for (let k = 0; k < 4; k++) {
      const isBuy = k % 2 === 0;
      const bestOpp = isBuy ? this.engine.book.bestAsk() : this.engine.book.bestBid();
      if (!bestOpp) break;
      const fillQty = this.spec.lotStep * BigInt(this.rng.nextInt(1, 3));
      const res = this.engine.submitOrder({
        accountId: isBuy ? MAKER_A : MAKER_B,
        side: isBuy ? Side.Bid : Side.Ask,
        priceTicks: bestOpp.priceTicks,
        qtyAtomic: fillQty,
        ioc: true,
      });
      for (const f of res.fills) {
        this.lastPriceTicks = f.priceTicks;
        this.vol24hAtomic += f.qtyAtomic;
      }
    }
  }

  _seedCandles() {
    const nowSec = Math.floor(Date.now() / 1000);
    const barCount = 65;

    for (const [tf, secPerBar] of Object.entries(TIMEFRAME_SECONDS)) {
      const bars = [];
      let prevClose = this.spec.initialPriceTicks - this.spec.tickStep * 12n;
      if (prevClose <= 0n) prevClose = this.spec.initialPriceTicks;

      const alignedNow = Math.floor(nowSec / secPerBar) * secPerBar;
      for (let i = barCount - 1; i >= 0; i--) {
        const tsSec = alignedNow - i * secPerBar;
        const deltaSteps = BigInt(this.rng.nextInt(-5, 6));
        const open = prevClose;
        let close = i === 0 ? this.lastPriceTicks : open + deltaSteps * this.spec.tickStep;
        if (close <= this.spec.tickStep * 5n) close = this.spec.tickStep * 10n;

        const wickUp = BigInt(this.rng.nextInt(1, 4)) * this.spec.tickStep;
        const wickDn = BigInt(this.rng.nextInt(1, 4)) * this.spec.tickStep;
        const high = (open > close ? open : close) + wickUp;
        const lowRaw = (open < close ? open : close) - wickDn;
        const low = lowRaw > 0n ? lowRaw : this.spec.tickStep;
        const volume = this.spec.lotStep * BigInt(this.rng.nextInt(10, 75));

        bars.push({
          tsSec,
          label: formatBarLabel(tsSec, tf),
          open,
          high,
          low,
          close,
          volume,
        });
        prevClose = close;
      }
      this.candlesByTf[tf] = bars;
    }

    // Derive 24h stats from 1m bars
    this._recompute24hStats();
  }

  _recompute24hStats() {
    const bars = this.candlesByTf['1m'] || [];
    if (bars.length === 0) return;
    this.open24hTicks = bars[0].open;
    let hi = bars[0].high;
    let lo = bars[0].low;
    let vol = 0n;
    for (const b of bars) {
      if (b.high > hi) hi = b.high;
      if (b.low < lo) lo = b.low;
      vol += b.volume;
    }
    this.high24hTicks = hi;
    this.low24hTicks = lo;
    this.vol24hAtomic = vol;
  }

  recordTradeIntoCandles(priceTicks, qtyAtomic) {
    this.lastPriceTicks = priceTicks;
    if (priceTicks > this.high24hTicks) this.high24hTicks = priceTicks;
    if (priceTicks < this.low24hTicks) this.low24hTicks = priceTicks;
    this.vol24hAtomic += qtyAtomic;

    const nowSec = Math.floor(Date.now() / 1000);
    for (const [tf, secPerBar] of Object.entries(TIMEFRAME_SECONDS)) {
      const bars = this.candlesByTf[tf];
      if (!bars || bars.length === 0) continue;
      const bucket = Math.floor(nowSec / secPerBar) * secPerBar;
      const last = bars[bars.length - 1];
      if (last.tsSec === bucket) {
        if (priceTicks > last.high) last.high = priceTicks;
        if (priceTicks < last.low) last.low = priceTicks;
        last.close = priceTicks;
        last.volume += qtyAtomic;
      } else {
        bars.push({
          tsSec: bucket,
          label: formatBarLabel(bucket, tf),
          open: last.close,
          high: priceTicks > last.close ? priceTicks : last.close,
          low: priceTicks < last.close ? priceTicks : last.close,
          close: priceTicks,
          volume: qtyAtomic,
        });
        if (bars.length > 120) bars.shift();
      }
    }
  }

  stepMarketMaker() {
    this.mmTickCounter += 1;
    const step = this.spec.tickStep;
    const lot = this.spec.lotStep;

    // Maintain balanced resting quotes around lastPriceTicks
    const bb = this.engine.book.bestBid();
    const ba = this.engine.book.bestAsk();
    const refPrice = bb && ba
      ? (bb.priceTicks + ba.priceTicks) / 2n
      : this.lastPriceTicks;

    // 1. Prune stale maker orders if book grows deep
    const all = this.engine.book.allOrders();
    const makerOrders = all.filter((o) => o.accountId === MAKER_A || o.accountId === MAKER_B);
    if (makerOrders.length > 42) {
      const oldest = makerOrders[0];
      try {
        this.engine.cancelOrder(oldest.orderId);
      } catch {
        // already filled
      }
    }

    // 2. Refresh 1 bid and 1 ask quote
    const drift = BigInt(this.rng.nextInt(-2, 2)) * step;
    const center = refPrice + drift > step * 10n ? refPrice + drift : refPrice;
    const bidLvl = center - BigInt(this.rng.nextInt(1, 5)) * step;
    const askLvl = center + BigInt(this.rng.nextInt(1, 5)) * step;

    if (bidLvl > 0n && (!ba || bidLvl < ba.priceTicks)) {
      this.engine.submitOrder({
        accountId: this.mmTickCounter % 2 === 0 ? MAKER_A : MAKER_B,
        side: Side.Bid,
        priceTicks: bidLvl,
        qtyAtomic: lot * BigInt(this.rng.nextInt(2, 10)),
      });
    }
    if (askLvl > 0n && (!bb || askLvl > bb.priceTicks)) {
      this.engine.submitOrder({
        accountId: this.mmTickCounter % 2 === 0 ? MAKER_B : MAKER_A,
        side: Side.Ask,
        priceTicks: askLvl,
        qtyAtomic: lot * BigInt(this.rng.nextInt(2, 10)),
      });
    }

    // 3. Periodically execute a small synthetic taker trade to move tape & candles
    if (this.mmTickCounter % 2 === 0) {
      const isBuy = this.rng.nextFloat() >= 0.48;
      const opp = isBuy ? this.engine.book.bestAsk() : this.engine.book.bestBid();
      if (opp) {
        const takerAcct = opp.accountId === MAKER_A ? MAKER_B : MAKER_A;
        const maxTake = lot * BigInt(this.rng.nextInt(1, 4));
        const qty = maxTake < opp.qtyAtomic ? maxTake : opp.qtyAtomic;
        if (qty > 0n) {
          const res = this.engine.submitOrder({
            accountId: takerAcct,
            side: isBuy ? Side.Bid : Side.Ask,
            priceTicks: opp.priceTicks,
            qtyAtomic: qty,
            ioc: true,
          });
          for (const f of res.fills) {
            this.recordTradeIntoCandles(f.priceTicks, f.qtyAtomic);
          }
        }
      }
    }
  }
}

// ============================================================================
// Application State & DOM Controller
// ============================================================================

const state = {
  seed: DEFAULT_SEED,
  activeView: 'spot',
  activePair: 'SYN_BTC/SYN_USD',
  activeTimeframe: '1m',
  chartMode: 'candles',
  orderType: 'Limit',
  orderSide: Side.Bid,
  activeDockTab: 'open-orders',
  mmRunning: true,
  mmTimerId: null,
  auditBus: null,
  markets: {},
  activeIntentId: null,
  nextWdNonce: 1,
  loopbackUrl: 'http://127.0.0.1:8088',
  loopbackMode: 'offline-sim',
  autoPollTimerId: null,
  lastLoopbackStatus: 'offline',
  testnetCredentialsConfigured: false,
  testnetTimerId: null,
};

const apiClient = new LoopbackApiClient({ baseUrl: state.loopbackUrl, timeoutMs: 2500 });

const TESTNET_API_BASE = 'http://127.0.0.1:8088/v1/testnet';

let chartRenderer = null;

function activeMarket() {
  return state.markets[state.activePair];
}

function initSimulation(seed = DEFAULT_SEED) {
  state.seed = seed;
  state.auditBus = new AuditBus();
  state.markets = {};
  for (const sym of Object.keys(MARKET_PAIRS)) {
    state.markets[sym] = new MarketContext(sym, seed, state.auditBus);
  }
  state.activeIntentId = null;
  state.nextWdNonce = 1;

  const m = activeMarket();
  document.getElementById('order-price-input').value = formatScaled(
    m.lastPriceTicks,
    m.spec.priceDecimals,
  ).replace(/,/g, '');
  document.getElementById('wd-nonce').value = String(state.nextWdNonce);
  syncPairLabels();
  renderAll();
}

function showToast(message, kind = 'ok') {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast ${kind === 'err' ? 'err' : kind === 'warn' ? 'warn' : ''}`;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => {
    el.remove();
  }, 4200);
}

// ============================================================================
// Rendering Functions
// ============================================================================

function syncPairLabels() {
  const m = activeMarket();
  document.getElementById('ticker-pair-title').textContent = m.spec.symbol;
  document.getElementById('ticker-vol-unit').textContent = m.spec.baseAsset;
  document.querySelectorAll('.base-sym').forEach((el) => {
    el.textContent = m.spec.baseAsset;
  });
  document.querySelectorAll('.quote-sym').forEach((el) => {
    el.textContent = m.spec.quoteAsset;
  });
  document.getElementById('price-unit-label').textContent = m.spec.quoteAsset;
  document.getElementById('qty-unit-label').textContent = m.spec.baseAsset;
  document.getElementById('wd-asset').value = m.spec.baseAsset;

  const cta = document.getElementById('submit-order-btn');
  cta.textContent = `${state.orderSide === Side.Bid ? 'Buy' : 'Sell'} ${m.spec.baseAsset}`;
  cta.className = `cta-btn ${state.orderSide === Side.Bid ? 'buy' : 'sell'}`;
}

function renderTicker() {
  const m = activeMarket();
  const pd = m.spec.priceDecimals;
  const bd = m.spec.baseDecimals;

  const lastEl = document.getElementById('ticker-last-price');
  const chgEl = document.getElementById('ticker-change');
  lastEl.textContent = formatScaled(m.lastPriceTicks, pd);

  const openNum = Number(m.open24hTicks);
  const lastNum = Number(m.lastPriceTicks);
  const pct = openNum > 0 ? ((lastNum - openNum) / openNum) * 100 : 0;
  const isUp = pct >= 0;
  lastEl.className = `ticker-price mono ${isUp ? 'up' : 'down'}`;
  chgEl.className = `ticker-change mono ${isUp ? 'up' : 'down'}`;
  chgEl.textContent = `${isUp ? '+' : ''}${pct.toFixed(2)}%`;

  document.getElementById('ticker-high').textContent = formatScaled(m.high24hTicks, pd);
  document.getElementById('ticker-low').textContent = formatScaled(m.low24hTicks, pd);
  document.getElementById('ticker-vol').textContent = formatScaled(m.vol24hAtomic, bd);

  const parityBadge = document.getElementById('parity-badge');
  const invBase = m.engine.baseLedger.verifyInvariants();
  const invQuote = m.engine.quoteLedger.verifyInvariants();
  const ok = invBase.isGreen && invQuote.isGreen && m.engine.dustLeaked === 0n && m.engine.book.isUncrossed();
  parityBadge.textContent = ok ? '0-dust i128' : 'INVARIANT ALERT';
  parityBadge.className = `stat-value mono ${ok ? 'badge-green' : 'badge-red'}`;
}

function renderChart() {
  if (!chartRenderer) return;
  const m = activeMarket();
  chartRenderer.setMode(state.chartMode);
  chartRenderer.setData({
    candles: m.candlesByTf[state.activeTimeframe] || [],
    depth: m.engine.book.getL2Depth(20),
    pairSpec: m.spec,
  });
}

function renderOrderBookAndTrades() {
  const m = activeMarket();
  const { asks, bids } = m.engine.book.getL2Depth(11);
  const pd = m.spec.priceDecimals;
  const bd = m.spec.baseDecimals;

  // Asks rendered top-down (highest ask at top, best ask at bottom near spread)
  const displayAsks = [...asks].reverse();
  let askCum = 0n;
  const askWithTotal = asks.map((a) => {
    askCum += a.qtyAtomic;
    return { ...a, cum: askCum };
  }).reverse();
  const maxAskCum = askCum > 0n ? askCum : 1n;

  const asksContainer = document.getElementById('ob-asks');
  asksContainer.innerHTML = askWithTotal
    .map((lvl) => {
      const pct = Number((lvl.cum * 100n) / maxAskCum);
      const priceStr = formatScaled(lvl.priceTicks, pd);
      return `<div class="ob-row ask" data-price="${priceStr.replace(/,/g, '')}">
        <span class="down">${priceStr}</span>
        <span class="align-right">${formatScaled(lvl.qtyAtomic, bd)}</span>
        <span class="align-right muted">${formatScaled(lvl.cum, bd)}</span>
        <div class="ob-depth-bar" style="width:${Math.min(100, pct)}%"></div>
      </div>`;
    })
    .join('');

  // Bids rendered top-down (best bid at top near spread)
  let bidCum = 0n;
  const bidWithTotal = bids.map((b) => {
    bidCum += b.qtyAtomic;
    return { ...b, cum: bidCum };
  });
  const maxBidCum = bidCum > 0n ? bidCum : 1n;

  const bidsContainer = document.getElementById('ob-bids');
  bidsContainer.innerHTML = bidWithTotal
    .map((lvl) => {
      const pct = Number((lvl.cum * 100n) / maxBidCum);
      const priceStr = formatScaled(lvl.priceTicks, pd);
      return `<div class="ob-row bid" data-price="${priceStr.replace(/,/g, '')}">
        <span class="up">${priceStr}</span>
        <span class="align-right">${formatScaled(lvl.qtyAtomic, bd)}</span>
        <span class="align-right muted">${formatScaled(lvl.cum, bd)}</span>
        <div class="ob-depth-bar" style="width:${Math.min(100, pct)}%"></div>
      </div>`;
    })
    .join('');

  // Spread row
  const bb = m.engine.book.bestBid();
  const ba = m.engine.book.bestAsk();
  const midEl = document.getElementById('ob-mid-price');
  const diffEl = document.getElementById('ob-spread-val');
  if (bb && ba) {
    const mid = (bb.priceTicks + ba.priceTicks) / 2n;
    const spread = ba.priceTicks - bb.priceTicks;
    midEl.textContent = formatScaled(mid, pd);
    diffEl.textContent = `Spread ${formatScaled(spread, pd)}`;
  } else {
    midEl.textContent = formatScaled(m.lastPriceTicks, pd);
    diffEl.textContent = 'Spread --';
  }

  // Recent Trades Tape
  const tape = document.getElementById('trades-tape');
  const trades = m.engine.tradeHistory.slice(0, 24);
  tape.innerHTML = trades
    .map((t) => {
      const isBuy = t.takerSide === Side.Bid;
      return `<div class="trade-row">
        <span class="${isBuy ? 'up' : 'down'}">${formatScaled(t.priceTicks, pd)}</span>
        <span class="align-right">${formatScaled(t.qtyAtomic, bd)}</span>
        <span class="align-right ${isBuy ? 'up' : 'down'}">${isBuy ? 'BUY' : 'SELL'}</span>
        <span class="align-right muted">${formatTimeHMS(t.timestamp)}</span>
      </div>`;
    })
    .join('');
}

function renderOrderTicketSummary() {
  const m = activeMarket();
  const baseBal = m.engine.baseLedger.getBalance(baseAccountId(TRADER_ID));
  const quoteBal = m.engine.quoteLedger.getBalance(quoteAccountId(TRADER_ID));

  const availEl = document.getElementById('ticket-avail-bal');
  if (state.orderSide === Side.Bid) {
    availEl.textContent = `${formatScaled(quoteBal, m.spec.quoteDecimals)} ${m.spec.quoteAsset}`;
  } else {
    availEl.textContent = `${formatScaled(baseBal, m.spec.baseDecimals)} ${m.spec.baseAsset}`;
  }

  let priceTicks = 0n;
  let qtyAtomic = 0n;
  try {
    if (state.orderType !== 'Market') {
      priceTicks = parseDecimalToAtomic(document.getElementById('order-price-input').value, m.spec.priceDecimals);
    }
    qtyAtomic = parseDecimalToAtomic(document.getElementById('order-qty-input').value, m.spec.baseDecimals);
  } catch {
    document.getElementById('ticket-notional').textContent = '--';
    document.getElementById('ticket-est-fee').textContent = '--';
    return;
  }

  const fillRow = document.getElementById('ticket-est-fill-row');
  const quoteEl = document.getElementById('ticket-notional');
  const feeEl = document.getElementById('ticket-est-fee');
  const fillEl = document.getElementById('ticket-est-fill');
  fillRow.classList.toggle('hidden', state.orderType !== 'Market');

  if (state.orderType === 'Market') {
    const book = m.engine.book;
    const levels = state.orderSide === Side.Bid ? book.asks : book.bids;
    const bestOpp = state.orderSide === Side.Bid ? book.bestAsk() : book.bestBid();
    if (!bestOpp) {
      fillEl.textContent = '0.0000';
      quoteEl.textContent = 'No liquidity';
      feeEl.textContent = '--';
      return;
    }

    const bandPrice = state.orderSide === Side.Bid
      ? (bestOpp.priceTicks * 105n) / 100n
      : (bestOpp.priceTicks * 95n) / 100n;
    const prices = [...levels.keys()].sort((left, right) => {
      if (left === right) return 0;
      const ascending = state.orderSide === Side.Bid;
      return (left < right) === ascending ? -1 : 1;
    });
    let remainingQty = qtyAtomic;
    let filledQty = 0n;
    let quoteAtomic = 0n;
    let estFee = 0n;
    let selfTradeRejected = false;

    for (const price of prices) {
      const insideBand = state.orderSide === Side.Bid ? price <= bandPrice : price >= bandPrice;
      if (!insideBand || remainingQty === 0n) break;
      for (const order of levels.get(price)) {
        if (order.accountId === TRADER_ID) {
          if (document.getElementById('stp-select').value === SelfTradePolicy.RejectTaker) {
            selfTradeRejected = true;
            break;
          }
          continue;
        }
        const fillQty = remainingQty < order.qtyAtomic ? remainingQty : order.qtyAtomic;
        const fillQuote = price * fillQty;
        filledQty += fillQty;
        remainingQty -= fillQty;
        quoteAtomic += fillQuote;
        estFee += computeTakerFeeAtomic(fillQuote, DEFAULT_FEE_BPS);
        if (remainingQty === 0n) break;
      }
      if (selfTradeRejected) break;
    }

    if (selfTradeRejected) {
      fillEl.textContent = 'Rejected (STP)';
      quoteEl.textContent = '--';
      feeEl.textContent = '--';
      return;
    }

    fillEl.textContent = `${formatScaled(filledQty, m.spec.baseDecimals)} ${m.spec.baseAsset}`;
    quoteEl.textContent = `${formatScaled(quoteAtomic, m.spec.quoteDecimals)} ${m.spec.quoteAsset}`;
    feeEl.textContent = `${formatScaled(estFee, m.spec.quoteDecimals)} ${m.spec.quoteAsset}`;
    return;
  }

  const quoteAtomic = priceTicks * qtyAtomic;
  const estFee = computeTakerFeeAtomic(quoteAtomic, DEFAULT_FEE_BPS);
  quoteEl.textContent = `${formatScaled(quoteAtomic, m.spec.quoteDecimals)} ${m.spec.quoteAsset}`;
  feeEl.textContent = `${formatScaled(estFee, m.spec.quoteDecimals)} ${m.spec.quoteAsset}`;
}

function renderDock() {
  const m = activeMarket();
  const pd = m.spec.priceDecimals;
  const bd = m.spec.baseDecimals;
  const qd = m.spec.quoteDecimals;

  const openOrders = m.engine.book.allOrders().filter((o) => o.accountId === TRADER_ID);
  document.getElementById('open-orders-count').textContent = String(openOrders.length);

  const container = document.getElementById('dock-content');

  if (state.activeDockTab === 'open-orders') {
    if (openOrders.length === 0) {
      container.innerHTML = '<div class="empty-cell">No open resting orders for trader_01.</div>';
      return;
    }
    container.innerHTML = `<table class="data-table mono">
      <thead>
        <tr>
          <th>Order ID</th>
          <th>Side</th>
          <th>Price (${m.spec.quoteAsset})</th>
          <th>Remaining (${m.spec.baseAsset})</th>
          <th>Seq</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody>
        ${openOrders
          .map(
            (o) => `<tr>
              <td>${escapeHtml(o.orderId)}</td>
              <td><span class="tag ${o.side === Side.Bid ? 'tag-green' : 'tag-red'}">${o.side}</span></td>
              <td>${formatScaled(o.priceTicks, pd)}</td>
              <td>${formatScaled(o.qtyAtomic, bd)}</td>
              <td>#${o.seq}</td>
              <td><button type="button" class="btn btn-sm btn-danger-outline cancel-order-btn" data-order-id="${escapeHtml(o.orderId)}">Cancel</button></td>
            </tr>`,
          )
          .join('')}
      </tbody>
    </table>`;
  } else if (state.activeDockTab === 'order-history') {
    const hist = m.engine.orderHistory.filter((o) => o.accountId === TRADER_ID).slice(0, 50);
    if (hist.length === 0) {
      container.innerHTML = '<div class="empty-cell">No order history for trader_01 yet.</div>';
      return;
    }
    container.innerHTML = `<table class="data-table mono">
      <thead>
        <tr>
          <th>Time</th>
          <th>Order ID</th>
          <th>Side</th>
          <th>Price</th>
          <th>Qty</th>
          <th>Filled</th>
          <th>STP</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${hist
          .map(
            (h) => `<tr>
              <td class="muted">${formatTimeHMS(h.timestamp)}</td>
              <td>${escapeHtml(h.orderId)}</td>
              <td><span class="tag ${h.side === Side.Bid ? 'tag-green' : 'tag-red'}">${h.side}</span></td>
              <td>${formatScaled(h.priceTicks, pd)}</td>
              <td>${formatScaled(h.qtyAtomic, bd)}</td>
              <td>${formatScaled(h.filledQtyAtomic, bd)}</td>
              <td>${escapeHtml(h.stp)}</td>
              <td><span class="tag tag-muted">${escapeHtml(h.status)}</span></td>
            </tr>`,
          )
          .join('')}
      </tbody>
    </table>`;
  } else if (state.activeDockTab === 'trade-history') {
    const fills = m.engine.tradeHistory
      .filter((t) => t.takerAccount === TRADER_ID || t.makerAccount === TRADER_ID)
      .slice(0, 50);
    if (fills.length === 0) {
      container.innerHTML = '<div class="empty-cell">No settled fills involving trader_01 yet.</div>';
      return;
    }
    container.innerHTML = `<table class="data-table mono">
      <thead>
        <tr>
          <th>Fill #</th>
          <th>Role</th>
          <th>Price</th>
          <th>Qty (${m.spec.baseAsset})</th>
          <th>Notional (${m.spec.quoteAsset})</th>
          <th>Taker Fee (17 bps)</th>
          <th>Time</th>
        </tr>
      </thead>
      <tbody>
        ${fills
          .map((t) => {
            const role = t.takerAccount === TRADER_ID ? 'Taker' : 'Maker';
            return `<tr>
              <td>#${t.fillSeq}</td>
              <td>${role}</td>
              <td class="${t.takerSide === Side.Bid ? 'up' : 'down'}">${formatScaled(t.priceTicks, pd)}</td>
              <td>${formatScaled(t.qtyAtomic, bd)}</td>
              <td>${formatScaled(t.quoteAtomic, qd)}</td>
              <td>${formatScaled(t.takerFeeAtomic, qd)}</td>
              <td class="muted">${formatTimeHMS(t.timestamp)}</td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table>`;
  } else {
    // Assets tab
    const rows = [
      ...m.engine.baseLedger.accounts.values(),
      ...m.engine.quoteLedger.accounts.values(),
    ].filter((a) => a.accountId.startsWith(TRADER_ID) || a.accountId.startsWith('escrow_') || a.accountId === 'sys_fee_QUOTE');

    container.innerHTML = `<table class="data-table mono">
      <thead>
        <tr>
          <th>Account ID</th>
          <th>Asset</th>
          <th>Kind</th>
          <th>Formatted Balance</th>
          <th>Atomic BigInt Units</th>
        </tr>
      </thead>
      <tbody>
        ${rows
          .map((a) => {
            const dec = a.asset === m.spec.quoteAsset ? qd : bd;
            return `<tr>
              <td>${escapeHtml(a.accountId)}</td>
              <td>${escapeHtml(a.asset)}</td>
              <td><span class="tag tag-blue">${escapeHtml(a.kind)}</span></td>
              <td>${formatScaled(a.balanceAtomic, dec)}</td>
              <td class="muted">${a.balanceAtomic.toString()}n</td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table>`;
  }
}

// ============================================================================
// View 2: FROST Custody & Withdrawals Rendering
// ============================================================================

function getBuilderIntentDraft() {
  const m = activeMarket();
  const destSel = document.getElementById('wd-dest-select').value;
  const destination = destSel === '__custom__'
    ? document.getElementById('wd-custom-dest').value.trim()
    : destSel;
  const nonceVal = Math.max(1, parseInt(document.getElementById('wd-nonce').value || '1', 10));
  const amountRaw = document.getElementById('wd-amount').value.trim();

  let amountAtomic = 0n;
  try {
    amountAtomic = parseDecimalToAtomic(amountRaw, m.spec.baseDecimals);
  } catch {
    amountAtomic = 0n;
  }

  return {
    intentId: `wd-${m.spec.baseAsset.toLowerCase()}-${nonceVal}`,
    accountId: TRADER_ID,
    asset: m.spec.baseAsset,
    amountAtomic,
    destination,
    nonce: BigInt(nonceVal),
  };
}

function renderCustodyView() {
  const m = activeMarket();
  const bd = m.spec.baseDecimals;

  // Live canonical preimage preview
  const draft = getBuilderIntentDraft();
  const canonical = canonicalWithdrawalBytes(draft);
  document.getElementById('wd-canonical-hex').textContent = bytesToHex(canonical);
  document.getElementById('wd-digest-hex').textContent = sha256Hex(canonical);

  // Velocity meter
  const vel = m.custody.getVelocityStatus();
  const pct = vel.cap > 0n ? Math.min(100, Number((vel.used * 100n) / vel.cap)) : 0;
  document.getElementById('velocity-numbers').textContent =
    `${formatScaled(vel.used, bd)} / ${formatScaled(vel.cap, bd)} ${m.spec.baseAsset}`;
  const bar = document.getElementById('velocity-bar');
  bar.style.width = `${pct}%`;
  bar.style.background = pct >= 90 ? '#f6465d' : pct >= 65 ? '#f0b90b' : '#00c087';
  document.getElementById('velocity-remaining').textContent =
    `Remaining 24h capacity: ${formatScaled(vel.remaining, bd)} ${m.spec.baseAsset} (${vel.remaining.toString()}n atomic)`;

  // Escrow tracking box
  const traderBase = m.engine.baseLedger.getBalance(baseAccountId(TRADER_ID));
  const escrowBal = m.engine.baseLedger.getBalance(m.custody.escrowAccountId);
  const lockedIntents = [...m.custody.records.values()].filter(
    (r) => r.status !== IntentStatus.BroadcastSimulated && r.status !== IntentStatus.Rejected,
  ).length;
  document.getElementById('escrow-tracking-box').innerHTML = `
    <div class="escrow-stat-card">
      <div class="muted">${escapeHtml(baseAccountId(TRADER_ID))}</div>
      <strong>${formatScaled(traderBase, bd)} ${m.spec.baseAsset}</strong>
      <div class="muted">${traderBase.toString()}n</div>
    </div>
    <div class="escrow-stat-card">
      <div class="muted">${escapeHtml(m.custody.escrowAccountId)}</div>
      <strong class="accent-text">${formatScaled(escrowBal, bd)} ${m.spec.baseAsset}</strong>
      <div class="muted">${escrowBal.toString()}n</div>
    </div>
    <div class="escrow-stat-card">
      <div class="muted">Active Escrowed Intents</div>
      <strong>${lockedIntents}</strong>
      <div class="muted">Threshold: 2-of-3</div>
    </div>
  `;

  // Active Intent Ceremony State
  const rec = state.activeIntentId ? m.custody.records.get(state.activeIntentId) : null;
  document.getElementById('frost-active-intent-label').textContent = rec
    ? `${rec.intent.intentId} · ${rec.status}`
    : 'No Active Intent';

  // Stepper highlights
  const steps = document.querySelectorAll('#ceremony-stepper .step-item');
  steps.forEach((s) => {
    s.classList.remove('done', 'active');
  });
  if (rec) {
    const sEscrow = document.querySelector('[data-step="escrow"]');
    const sQuorum = document.querySelector('[data-step="quorum"]');
    const sR1 = document.querySelector('[data-step="round1"]');
    const sR2 = document.querySelector('[data-step="round2"]');

    sEscrow.classList.add('done');
    if (rec.status === IntentStatus.Pending) {
      sQuorum.classList.add('active');
    } else {
      sQuorum.classList.add('done');
    }
    if (rec.status === IntentStatus.Approved) {
      sR1.classList.add('active');
    } else if (
      rec.status === IntentStatus.Committed ||
      rec.status === IntentStatus.Signed ||
      rec.status === IntentStatus.BroadcastSimulated
    ) {
      sR1.classList.add('done');
    }
    if (rec.status === IntentStatus.Committed) {
      sR2.classList.add('active');
    } else if (
      rec.status === IntentStatus.Signed ||
      rec.status === IntentStatus.BroadcastSimulated
    ) {
      sR2.classList.add('done');
    }
  }

  // Approver buttons
  for (const app of DEFAULT_APPROVERS) {
    const btn = document.querySelector(`.approver-btn[data-approver="${app}"]`);
    const stEl = document.getElementById(`app-status-${app}`);
    const approved = rec ? rec.approvers.has(app) : false;
    btn.classList.toggle('approved', approved);
    btn.disabled = !rec || rec.status !== IntentStatus.Pending || approved;
    stEl.textContent = approved ? 'Approved' : rec ? 'Click to Approve' : 'Waiting';
  }

  const r1Btn = document.getElementById('frost-r1-btn');
  const r2Btn = document.getElementById('frost-r2-btn');
  const reuseBtn = document.getElementById('frost-reuse-btn');
  const bcastBtn = document.getElementById('frost-broadcast-btn');
  const outEl = document.getElementById('frost-ceremony-output');

  r1Btn.disabled = !rec || rec.status !== IntentStatus.Approved;
  r2Btn.disabled = !rec || rec.status !== IntentStatus.Committed;
  reuseBtn.disabled = !rec || (rec.status !== IntentStatus.Signed && rec.status !== IntentStatus.BroadcastSimulated);
  bcastBtn.disabled = !rec || rec.status !== IntentStatus.Signed;

  if (!rec) {
    outEl.textContent = 'Submit a withdrawal intent to lock escrow and begin the 2-of-3 FROST ceremony.';
  } else if (rec.status === IntentStatus.Pending) {
    outEl.textContent =
      `Intent ${rec.intent.intentId} escrowed (${rec.escrowEntryId}).\n` +
      `Digest: ${rec.digestHex}\n` +
      `Approvals: ${rec.approvers.size} / 2 required (${[...rec.approvers].join(', ') || 'none'}).`;
  } else if (rec.status === IntentStatus.Approved) {
    outEl.textContent =
      `2-of-3 Quorum reached by [${[...rec.approvers].join(', ')}].\n` +
      `Ready for Round 1 single-use nonce commitment generation.`;
  } else if (rec.status === IntentStatus.Committed) {
    outEl.textContent =
      `Round 1 Commitments generated for session ${rec.sessionId}:\n` +
      JSON.stringify(rec.round1Commitments, null, 2);
  } else if (rec.status === IntentStatus.Signed || rec.status === IntentStatus.BroadcastSimulated) {
    outEl.textContent =
      `Status: ${rec.status}\n` +
      `Group PK: ${rec.receipt.groupPublicKeyHex}\n` +
      `Aggregated FROST Signature: ${rec.receipt.signatureHex}\n` +
      `Signers: [${rec.receipt.signers.join(', ')}] (Round 1 nonces consumed & deleted).`;
  }

  // Intents Table
  const records = [...m.custody.records.values()].reverse();
  const tableEl = document.getElementById('custody-intents-table');
  if (records.length === 0) {
    tableEl.innerHTML = '<div class="empty-cell">No withdrawal intents submitted yet.</div>';
  } else {
    tableEl.innerHTML = `<table class="data-table mono">
      <thead>
        <tr>
          <th>Intent ID</th>
          <th>Destination</th>
          <th>Amount</th>
          <th>Nonce</th>
          <th>Approvals</th>
          <th>Status</th>
          <th>Digest (Prefix)</th>
        </tr>
      </thead>
      <tbody>
        ${records
          .map((r) => {
            const selected = r.intent.intentId === state.activeIntentId;
            const statusClass = r.status === IntentStatus.BroadcastSimulated || r.status === IntentStatus.Signed
              ? 'tag-green'
              : r.status === IntentStatus.Rejected
                ? 'tag-red'
                : 'tag-amber';
            return `<tr class="clickable-row ${selected ? 'selected-row' : ''}" data-intent-id="${escapeHtml(r.intent.intentId)}">
              <td>${escapeHtml(r.intent.intentId)}</td>
              <td>${escapeHtml(r.intent.destination)}</td>
              <td>${formatScaled(r.intent.amountAtomic, bd)} ${m.spec.baseAsset}</td>
              <td>#${r.intent.nonce.toString()}</td>
              <td>${r.approvers.size}/2 (${escapeHtml([...r.approvers].join(', ') || '-')})</td>
              <td><span class="tag ${statusClass}">${escapeHtml(r.status)}</span></td>
              <td class="muted">${r.digestHex.slice(0, 18)}…</td>
            </tr>`;
          })
          .join('')}
      </tbody>
    </table>`;
  }
}

// ============================================================================
// View 3: Ledger & Invariants Rendering
// ============================================================================

function renderLedgerView() {
  const m = activeMarket();
  const invBase = m.engine.baseLedger.verifyInvariants();
  const invQuote = m.engine.quoteLedger.verifyInvariants();
  const totalSum = invBase.totalBalanceSum + invQuote.totalBalanceSum;
  const totalSumZero = invBase.conservationHolds && invQuote.conservationHolds;
  const dustZero = m.engine.dustLeaked === 0n;
  const uncrossed = m.engine.book.isUncrossed();
  const nonNeg = invBase.nonNegativityHolds && invQuote.nonNegativityHolds;
  const chainCheck = state.auditBus.verifyChain();

  // Invariant Scorecard
  const cards = [
    { label: 'Total Sum == 0n', pass: totalSumZero, value: `${totalSum.toString()}n` },
    { label: 'Dust Leaked == 0n', pass: dustZero, value: `${m.engine.dustLeaked.toString()}n` },
    { label: 'Book Uncrossed', pass: uncrossed, value: uncrossed ? 'PASS (Bid < Ask)' : 'CROSSED' },
    { label: 'Non-Negative User Balances', pass: nonNeg, value: nonNeg ? 'PASS (0 negative)' : 'VIOLATION' },
    {
      label: 'Audit Hash Chain Valid',
      pass: chainCheck.valid,
      value: chainCheck.valid ? `PASS (${state.auditBus.events.length} ev)` : `BROKEN @ #${chainCheck.brokenSeq}`,
    },
  ];

  document.getElementById('invariant-scorecard').innerHTML = cards
    .map(
      (c) => `<div class="score-card ${c.pass ? 'pass' : 'fail'}">
        <span class="score-label">${escapeHtml(c.label)}</span>
        <span class="score-val mono ${c.pass ? 'up' : 'down'}">${escapeHtml(c.value)}</span>
      </div>`,
    )
    .join('');

  // Double-Entry Account Balances Table
  const accts = [
    ...m.engine.baseLedger.accounts.values(),
    ...m.engine.quoteLedger.accounts.values(),
  ];
  document.getElementById('ledger-accounts-table').innerHTML = `<table class="data-table mono">
    <thead>
      <tr>
        <th>Account ID</th>
        <th>Kind</th>
        <th>Asset</th>
        <th>Formatted</th>
        <th>Atomic BigInt</th>
      </tr>
    </thead>
    <tbody>
      ${accts
        .map((a) => {
          const dec = a.asset === m.spec.quoteAsset ? m.spec.quoteDecimals : m.spec.baseDecimals;
          const kindTag = a.kind === 'SystemOmnibus'
            ? 'tag-amber'
            : a.kind === 'Escrow'
              ? 'tag-blue'
              : a.kind === 'Fee'
                ? 'tag-green'
                : 'tag-muted';
          return `<tr>
            <td>${escapeHtml(a.accountId)}</td>
            <td><span class="tag ${kindTag}">${escapeHtml(a.kind)}</span></td>
            <td>${escapeHtml(a.asset)}</td>
            <td class="${a.balanceAtomic < 0n ? 'down' : ''}">${formatScaled(a.balanceAtomic, dec)}</td>
            <td class="muted">${a.balanceAtomic.toString()}n</td>
          </tr>`;
        })
        .join('')}
    </tbody>
  </table>`;

  // AuditBus Banner & Log
  const banner = document.getElementById('audit-chain-banner');
  const restoreBtn = document.getElementById('audit-restore-btn');
  if (chainCheck.valid) {
    banner.className = 'audit-banner pass mono';
    banner.textContent = `GCEX-V1-AUDIT-CHAIN Verified · ${state.auditBus.events.length} hash-chained events · 0 broken links`;
  } else {
    banner.className = 'audit-banner fail mono';
    banner.textContent = `TAMPER DETECTED: ${chainCheck.reason}`;
  }
  restoreBtn.classList.toggle('hidden', !state.auditBus.isTamperedSimulated());

  const recentAudit = [...state.auditBus.events].reverse().slice(0, 80);
  document.getElementById('audit-log-table').innerHTML = `<table class="data-table mono">
    <thead>
      <tr>
        <th>Seq</th>
        <th>Event Type</th>
        <th>Correlation ID</th>
        <th>Entry Hash</th>
        <th>Payload</th>
      </tr>
    </thead>
    <tbody>
      ${recentAudit
        .map((ev) => {
          const isBroken = !chainCheck.valid && chainCheck.brokenSeq === ev.seq;
          return `<tr class="${isBroken ? 'selected-row' : ''}">
            <td>#${ev.seq}</td>
            <td><span class="tag ${isBroken ? 'tag-red' : 'tag-blue'}">${escapeHtml(ev.eventType)}</span></td>
            <td class="muted">${escapeHtml(ev.correlationId)}</td>
            <td class="${isBroken ? 'down' : 'muted'}">${ev.entryHash.slice(0, 16)}…</td>
            <td class="muted">${escapeHtml(ev.payloadJson.slice(0, 90))}${ev.payloadJson.length > 90 ? '…' : ''}</td>
          </tr>`;
        })
        .join('')}
    </tbody>
  </table>`;
}

function renderAll() {
  renderTicker();
  renderOrderBookAndTrades();
  renderOrderTicketSummary();
  renderDock();
  if (state.activeView === 'spot') {
    renderChart();
  } else if (state.activeView === 'custody') {
    renderCustodyView();
  } else if (state.activeView === 'ledger') {
    renderLedgerView();
  }
}

function formatExchangeDecimal(value) {
  const [whole = '0', fraction] = String(value ?? '--').split('.');
  const groupedWhole = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return fraction ? `${groupedWhole}.${fraction}` : groupedWhole;
}

function appendTestnetRow(container, values, className = '') {
  const row = document.createElement('div');
  row.className = `testnet-book-row mono ${className}`.trim();
  for (const value of values) {
    const cell = document.createElement('span');
    cell.textContent = value;
    row.appendChild(cell);
  }
  container.appendChild(row);
}

function renderTestnetBook(depth) {
  const container = document.getElementById('testnet-orderbook');
  container.replaceChildren();
  const asks = Array.isArray(depth?.asks) ? depth.asks.slice(0, 10).reverse() : [];
  const bids = Array.isArray(depth?.bids) ? depth.bids.slice(0, 10) : [];
  if (asks.length === 0 && bids.length === 0) {
    container.textContent = 'No order-book depth returned for this symbol.';
    return;
  }
  appendTestnetRow(container, ['Price (USDT)', 'Quantity', 'Side'], 'testnet-book-head');
  for (const [price, quantity] of asks) {
    appendTestnetRow(container, [formatExchangeDecimal(price), formatExchangeDecimal(quantity), 'ASK'], 'testnet-ask');
  }
  for (const [price, quantity] of bids) {
    appendTestnetRow(container, [formatExchangeDecimal(price), formatExchangeDecimal(quantity), 'BID'], 'testnet-bid');
  }
}

function renderTestnetBalances(account) {
  const container = document.getElementById('testnet-balances');
  const balances = Array.isArray(account?.balances) ? account.balances : [];
  container.replaceChildren();
  const visible = balances.filter((balance) => /[1-9]/.test(`${balance.free ?? ''}${balance.locked ?? ''}`));
  if (visible.length === 0) {
    container.textContent = 'Account connected. No non-zero balances returned.';
    return;
  }
  for (const balance of visible) {
    const row = document.createElement('div');
    row.className = 'testnet-balance-row';
    const asset = document.createElement('strong');
    asset.className = 'mono';
    asset.textContent = String(balance.asset ?? '');
    const amounts = document.createElement('span');
    amounts.className = 'mono muted';
    amounts.textContent = `${formatExchangeDecimal(balance.free)} free · ${formatExchangeDecimal(balance.locked)} locked`;
    row.append(asset, amounts);
    container.appendChild(row);
  }
}

function updateTestnetOrderButton() {
  const confirmed = document.getElementById('testnet-order-confirm').checked;
  document.getElementById('testnet-submit-order').disabled = !confirmed || !state.testnetCredentialsConfigured;
}

async function refreshTestnet({ silent = false } = {}) {
  const symbol = document.getElementById('testnet-symbol').value;
  const sourcePill = document.getElementById('testnet-source-pill');
  const sourceText = document.getElementById('testnet-source-text');
  const accountState = document.getElementById('testnet-account-state');

  try {
    const [statusResponse, marketResponse] = await Promise.all([
      fetch(`${TESTNET_API_BASE}/status`),
      fetch(`${TESTNET_API_BASE}/market?symbol=${encodeURIComponent(symbol)}`),
    ]);
    const status = await statusResponse.json();
    const market = await marketResponse.json();
    if (!statusResponse.ok) throw new Error(status.error || `Local service returned HTTP ${statusResponse.status}`);
    if (!marketResponse.ok) throw new Error(market.error || `Market request returned HTTP ${marketResponse.status}`);

    state.testnetCredentialsConfigured = status.configured === true;
    sourcePill.className = 'status-pill online';
    sourceText.textContent = `Binance Spot Testnet · ${state.testnetCredentialsConfigured ? 'Keychain ready' : 'Market data only'}`;
    accountState.textContent = state.testnetCredentialsConfigured ? 'Loading account…' : 'Keychain credentials missing';

    const ticker = market.ticker ?? {};
    document.getElementById('testnet-last-price').textContent = formatExchangeDecimal(ticker.lastPrice);
    document.getElementById('testnet-price-change').textContent = `${ticker.priceChangePercent ?? '--'}%`;
    document.getElementById('testnet-high').textContent = formatExchangeDecimal(ticker.highPrice);
    document.getElementById('testnet-low').textContent = formatExchangeDecimal(ticker.lowPrice);
    document.getElementById('testnet-volume').textContent = formatExchangeDecimal(ticker.volume);
    document.getElementById('testnet-updated').textContent = `Updated ${formatTimeHMS(new Date())}`;
    renderTestnetBook(market.depth);

    if (state.testnetCredentialsConfigured) {
      try {
        const accountResponse = await fetch(`${TESTNET_API_BASE}/account`);
        const account = await accountResponse.json();
        if (!accountResponse.ok) throw new Error(account.error || `Account request returned HTTP ${accountResponse.status}`);
        renderTestnetBalances(account);
        accountState.textContent = 'Testnet account connected';
      } catch (error) {
        document.getElementById('testnet-balances').textContent = error.message;
        accountState.textContent = 'Testnet account authentication failed';
      }
    } else {
      document.getElementById('testnet-balances').textContent = 'Add both Binance Testnet credentials to macOS Keychain to load balances and submit orders.';
    }
    updateTestnetOrderButton();
  } catch (error) {
    sourcePill.className = 'status-pill offline';
    sourceText.textContent = 'Local Testnet adapter offline';
    accountState.textContent = 'Unable to reach local exchange-api';
    document.getElementById('testnet-orderbook').textContent = error.message;
    document.getElementById('testnet-balances').textContent = 'Start the local Rust exchange-api to connect to Binance Spot Testnet.';
    state.testnetCredentialsConfigured = false;
    updateTestnetOrderButton();
    if (!silent) showToast(error.message, 'err');
  }
}

async function submitTestnetOrder() {
  const feedback = document.getElementById('testnet-order-feedback');
  const orderType = document.getElementById('testnet-order-type').value;
  const request = {
    symbol: document.getElementById('testnet-symbol').value,
    side: document.getElementById('testnet-side').value,
    order_type: orderType,
    quantity: document.getElementById('testnet-quantity').value.trim(),
  };
  if (orderType === 'LIMIT') {
    request.price = document.getElementById('testnet-limit-price').value.trim();
  }
  document.getElementById('testnet-submit-order').disabled = true;
  feedback.textContent = 'Submitting to Binance Spot Testnet…';
  feedback.className = 'inline-feedback';
  try {
    const response = await fetch(`${TESTNET_API_BASE}/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(request),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Order request returned HTTP ${response.status}`);
    feedback.textContent = `Testnet order accepted · ${result.symbol} · ${result.side} · ${result.status} · order ${result.orderId}`;
    feedback.className = 'inline-feedback ok';
    showToast('Order accepted by Binance Spot Testnet');
    await refreshTestnet({ silent: true });
  } catch (error) {
    feedback.textContent = error.message;
    feedback.className = 'inline-feedback err';
    showToast(error.message, 'err');
  } finally {
    document.getElementById('testnet-order-confirm').checked = false;
    updateTestnetOrderButton();
  }
}

// ============================================================================
// Loopback API Connector (Strictly 127.0.0.1 / localhost / [::1])
// ============================================================================

async function pollLoopbackApi({ silent = false } = {}) {
  const inputEl = document.getElementById('api-url-input');
  const msgEl = document.getElementById('api-validation-msg');
  const outEl = document.getElementById('api-json-output');
  const timeEl = document.getElementById('api-last-probe-time');
  const pillEl = document.getElementById('loopback-pill');
  const pillText = document.getElementById('loopback-pill-text');
  const modeValEl = document.getElementById('api-mode-val');
  const auditCountEl = document.getElementById('api-audit-count-val');
  const outboxPendingEl = document.getElementById('api-outbox-pending-val');

  let baseUrl;
  try {
    baseUrl = apiClient.setBaseUrl(inputEl.value.trim());
    state.loopbackUrl = baseUrl;
    msgEl.textContent = '';
    msgEl.className = 'inline-feedback';
  } catch (err) {
    msgEl.textContent = err.message;
    msgEl.className = 'inline-feedback err';
    pillEl.className = 'status-pill offline';
    pillText.textContent = 'Loopback Rejected';
    modeValEl.textContent = 'rejected';
    auditCountEl.textContent = '--';
    outboxPendingEl.textContent = '--';
    if (!silent) showToast(err.message, 'err');
    return;
  }

  try {
    const [healthRes, invRes] = await Promise.all([
      apiClient.fetchHealth(),
      apiClient.fetchInvariants({ keyId: 'synthetic-read' }),
    ]);
    const healthJson = healthRes.data;
    const invJson = invRes.data;
    const mode = healthJson?.mode || 'unknown';
    state.loopbackMode = mode;

    pillEl.className = healthRes.ok && invRes.ok ? 'status-pill online' : 'status-pill offline';
    pillText.textContent = `${new URL(baseUrl).host} · ${mode}`;
    timeEl.textContent = formatTimeHMS(new Date());
    modeValEl.textContent = mode;

    if (invRes.ok && invJson) {
      auditCountEl.textContent = String(invJson.audit_event_count ?? '--');
      outboxPendingEl.textContent = Object.prototype.hasOwnProperty.call(invJson, 'audit_outbox_pending')
        ? String(invJson.audit_outbox_pending)
        : 'n/a (synthetic)';
      const ledgerOk = invJson.ledger?.conservation_holds !== false
        && invJson.ledger?.non_negativity_holds !== false;
      msgEl.textContent = `Signed probe OK (${invRes.keyId}) · mode=${mode} · ledger=${ledgerOk ? 'GREEN' : 'ALERT'} · chain=${invJson.audit_chain_valid ? 'VALID' : 'INVALID'}`;
      msgEl.className = 'inline-feedback ok';
      state.lastLoopbackStatus = 'online';
      if (!silent) showToast(`Loopback exchange-api connected (${mode})`);
    } else {
      auditCountEl.textContent = '--';
      outboxPendingEl.textContent = '--';
      msgEl.textContent = `Health HTTP ${healthRes.status}, Invariants HTTP ${invRes.status}: ${invRes.error || 'auth failed'}`;
      msgEl.className = 'inline-feedback err';
      state.lastLoopbackStatus = 'error';
      if (!silent) showToast(`Invariants probe failed (HTTP ${invRes.status})`, 'err');
    }

    outEl.textContent = JSON.stringify(
      {
        signing_key: invRes.keyId,
        health_status: healthRes.status,
        invariants_status: invRes.status,
        health: healthJson,
        invariants: invJson,
      },
      null,
      2,
    );
  } catch (err) {
    state.loopbackMode = 'offline-sim';
    pillEl.className = 'status-pill offline';
    pillText.textContent = `${new URL(baseUrl).host} · Offline Sim`;
    timeEl.textContent = formatTimeHMS(new Date());
    modeValEl.textContent = 'offline-sim';
    auditCountEl.textContent = '--';
    outboxPendingEl.textContent = '--';
    msgEl.textContent = 'Loopback API unreachable — running in offline in-browser simulation.';
    msgEl.className = 'inline-feedback';
    outEl.textContent = JSON.stringify(
      {
        mode: 'offline-in-browser-simulation',
        target: baseUrl,
        note: 'Start local Rust lab with: cargo run -p exchange-api (or GCEX_MODE=durable cargo run -p exchange-api)',
        detail: err.name === 'AbortError' ? 'Connection timed out' : err.message,
      },
      null,
      2,
    );
    state.lastLoopbackStatus = 'offline';
    if (!silent) showToast('Loopback API offline — using in-browser deterministic simulation', 'warn');
  }
}

async function triggerAuditRelay() {
  const inputEl = document.getElementById('api-url-input');
  const msgEl = document.getElementById('api-validation-msg');
  const outEl = document.getElementById('api-json-output');
  const timeEl = document.getElementById('api-last-probe-time');

  try {
    apiClient.setBaseUrl(inputEl.value.trim());
  } catch (err) {
    msgEl.textContent = err.message;
    msgEl.className = 'inline-feedback err';
    showToast(err.message, 'err');
    return;
  }

  try {
    const res = await apiClient.relayAudit({ keyId: 'synthetic-trade' });
    timeEl.textContent = formatTimeHMS(new Date());
    if (res.status === 404) {
      msgEl.textContent = 'POST /v1/audit/relay returned 404 — server is in synthetic mode (no Postgres outbox). Start with GCEX_MODE=durable.';
      msgEl.className = 'inline-feedback';
      showToast('Audit relay requires GCEX_MODE=durable', 'warn');
    } else if (res.ok) {
      msgEl.textContent = `Relay OK (${res.keyId}) · delivered=${String(res.data?.delivered)}`;
      msgEl.className = 'inline-feedback ok';
      showToast(`Audit outbox relay completed (delivered=${String(res.data?.delivered)})`);
    } else {
      msgEl.textContent = `Relay failed (HTTP ${res.status}): ${res.error}`;
      msgEl.className = 'inline-feedback err';
      showToast(`Audit relay failed: ${res.error}`, 'err');
    }
    outEl.textContent = JSON.stringify(
      {
        action: 'POST /v1/audit/relay',
        mode: state.loopbackMode,
        signing_key: res.keyId,
        status: res.status,
        response: res.data,
      },
      null,
      2,
    );
    if (res.ok) {
      await pollLoopbackApi({ silent: true });
    }
  } catch (err) {
    msgEl.textContent = `Relay error: ${err.message}`;
    msgEl.className = 'inline-feedback err';
    showToast(`Loopback API unreachable: ${err.message}`, 'err');
  }
}

function renderCustodyApiResult(label, resOrErr) {
  const metaEl = document.getElementById('custody-api-meta');
  const statusEl = document.getElementById('custody-api-status');
  const outEl = document.getElementById('custody-api-json-output');

  if (resOrErr instanceof Error) {
    metaEl.textContent = `${label} · Error`;
    statusEl.textContent = 'ERR';
    statusEl.className = 'mono down';
    outEl.textContent = JSON.stringify({ error: resOrErr.message }, null, 2);
    return;
  }

  metaEl.textContent = `${resOrErr.method} ${label} · key=${resOrErr.keyId}`;
  statusEl.textContent = `HTTP ${resOrErr.status}`;
  statusEl.className = `mono ${resOrErr.ok ? 'up' : 'down'}`;
  outEl.textContent = JSON.stringify(
    {
      mode: state.loopbackMode,
      status: resOrErr.status,
      key_id: resOrErr.keyId,
      response: resOrErr.data,
    },
    null,
    2,
  );
}

async function runCustodyApiAction(label, fn) {
  const urlInput = document.getElementById('api-url-input');
  try {
    apiClient.setBaseUrl(urlInput.value.trim());
    const res = await fn();
    renderCustodyApiResult(label, res);
    showToast(
      res.ok ? `${label} succeeded (HTTP ${res.status})` : `${label} rejected (HTTP ${res.status}): ${res.error}`,
      res.ok ? 'ok' : 'err',
    );
    return res;
  } catch (err) {
    renderCustodyApiResult(label, err);
    showToast(`${label} failed: ${err.message}`, 'err');
    return null;
  }
}

// ============================================================================
// Event Bindings & Simulation Loop
// ============================================================================

function switchView(viewName) {
  state.activeView = viewName;
  const testnetActive = viewName === 'testnet';
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view-pane').forEach((pane) => {
    pane.classList.toggle('active', pane.id === `view-${viewName}`);
  });
  document.getElementById('synthetic-pair-controls').classList.toggle('hidden', testnetActive);
  document.getElementById('synthetic-sim-controls').classList.toggle('hidden', testnetActive);
  document.getElementById('loopback-pill').classList.toggle('hidden', testnetActive);
  document.getElementById('synthetic-ticker-ribbon').classList.toggle('hidden', testnetActive);
  const environmentBadge = document.getElementById('environment-badge');
  environmentBadge.textContent = testnetActive
    ? 'BINANCE SPOT TESTNET · NO REAL FUNDS'
    : 'SYNTHETIC LAB · ZERO REAL FUNDS';
  environmentBadge.title = testnetActive
    ? 'External Binance Spot Testnet. Test orders only; no production endpoint is configured.'
    : 'Strictly isolated local synthetic simulation. Zero real funds or private keys.';
  renderAll();
  if (testnetActive) refreshTestnet();
  if (viewName === 'spot' && chartRenderer) {
    requestAnimationFrame(() => chartRenderer.resize());
  }
}

function bindEvents() {
  // Nav view switchers
  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  // Loopback pill jumps to Ledger & Invariants connector
  document.getElementById('loopback-pill').addEventListener('click', () => {
    switchView('ledger');
    pollLoopbackApi({ silent: false });
  });

  document.getElementById('testnet-refresh-btn').addEventListener('click', () => refreshTestnet());
  document.getElementById('testnet-symbol').addEventListener('change', () => refreshTestnet());
  document.getElementById('testnet-order-type').addEventListener('change', (event) => {
    document.getElementById('testnet-price-field').classList.toggle('hidden', event.target.value === 'MARKET');
  });
  document.getElementById('testnet-order-confirm').addEventListener('change', updateTestnetOrderButton);
  document.getElementById('testnet-submit-order').addEventListener('click', submitTestnetOrder);

  // Pair selector
  document.getElementById('pair-select').addEventListener('change', (e) => {
    state.activePair = e.target.value;
    state.activeIntentId = null;
    const m = activeMarket();
    document.getElementById('order-price-input').value = formatScaled(
      m.lastPriceTicks,
      m.spec.priceDecimals,
    ).replace(/,/g, '');
    syncPairLabels();
    renderAll();
  });

  // MM Play/Pause & Reset Seed
  document.getElementById('mm-toggle-btn').addEventListener('click', (e) => {
    state.mmRunning = !state.mmRunning;
    e.target.textContent = state.mmRunning ? 'Pause MM' : 'Resume MM';
    showToast(state.mmRunning ? 'Synthetic Market Maker resumed' : 'Synthetic Market Maker paused', 'warn');
  });

  document.getElementById('reset-seed-btn').addEventListener('click', () => {
    initSimulation(DEFAULT_SEED);
    showToast(`Reset deterministic seed (${DEFAULT_SEED})`);
  });

  // Chart Timeframe & Mode
  document.querySelectorAll('.tf-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeTimeframe = btn.dataset.tf;
      document.querySelectorAll('.tf-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderChart();
    });
  });

  document.querySelectorAll('.mode-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.chartMode = btn.dataset.mode;
      document.querySelectorAll('.mode-btn').forEach((b) => b.classList.toggle('active', b === btn));
      renderChart();
    });
  });

  // Click Order Book row to populate Limit price
  const obClickHandler = (e) => {
    const row = e.target.closest('.ob-row');
    if (!row) return;
    if (state.orderType !== 'Limit') {
      state.orderType = 'Limit';
      document.querySelectorAll('#order-type-tabs .seg-btn').forEach((b) => {
        b.classList.toggle('active', b.dataset.otype === 'Limit');
      });
      document.getElementById('price-field-wrap').classList.remove('hidden');
    }
    document.getElementById('order-price-input').value = row.dataset.price;
    renderOrderTicketSummary();
  };
  document.getElementById('ob-asks').addEventListener('click', obClickHandler);
  document.getElementById('ob-bids').addEventListener('click', obClickHandler);

  // Order Ticket controls
  document.querySelectorAll('#order-type-tabs .seg-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.orderType = btn.dataset.otype;
      document.querySelectorAll('#order-type-tabs .seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
      document.getElementById('price-field-wrap').classList.toggle('hidden', state.orderType === 'Market');
      renderOrderTicketSummary();
    });
  });

  document.querySelectorAll('#order-side-toggle .side-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.orderSide = btn.dataset.side;
      document.querySelectorAll('#order-side-toggle .side-btn').forEach((b) => b.classList.toggle('active', b === btn));
      syncPairLabels();
      renderOrderTicketSummary();
    });
  });

  const applyPctSize = (pctInt) => {
    const m = activeMarket();
    const pct = BigInt(pctInt);
    let qtyAtomic = 0n;
    if (state.orderSide === Side.Bid) {
      const quoteBal = m.engine.quoteLedger.getBalance(quoteAccountId(TRADER_ID));
      let priceTicks = m.lastPriceTicks;
      try {
        if (state.orderType === 'Limit') {
          priceTicks = parseDecimalToAtomic(document.getElementById('order-price-input').value, m.spec.priceDecimals);
        } else {
          const ba = m.engine.book.bestAsk();
          if (ba) priceTicks = ba.priceTicks;
        }
      } catch {
        priceTicks = m.lastPriceTicks;
      }
      if (priceTicks > 0n) {
        // Reserve room for 17 bps fee: maxSpend = quoteBal * pct / 100
        const maxSpend = (quoteBal * pct) / 100n;
        const denom = priceTicks * (10_000n + DEFAULT_FEE_BPS);
        qtyAtomic = (maxSpend * 10_000n) / denom;
      }
    } else {
      const baseBal = m.engine.baseLedger.getBalance(baseAccountId(TRADER_ID));
      qtyAtomic = (baseBal * pct) / 100n;
    }
    document.getElementById('order-qty-input').value = formatScaled(qtyAtomic, m.spec.baseDecimals).replace(/,/g, '');
    document.getElementById('order-pct-slider').value = String(pctInt);
    renderOrderTicketSummary();
  };

  document.querySelectorAll('.pct-btn').forEach((btn) => {
    btn.addEventListener('click', () => applyPctSize(parseInt(btn.dataset.pct, 10)));
  });
  document.getElementById('order-pct-slider').addEventListener('input', (e) => {
    applyPctSize(parseInt(e.target.value, 10));
  });
  document.getElementById('order-price-input').addEventListener('input', renderOrderTicketSummary);
  document.getElementById('order-qty-input').addEventListener('input', renderOrderTicketSummary);

  // Submit Order CTA
  document.getElementById('submit-order-btn').addEventListener('click', () => {
    const m = activeMarket();
    const fb = document.getElementById('ticket-feedback');
    const stp = document.getElementById('stp-select').value;
    try {
      const qtyAtomic = parseDecimalToAtomic(document.getElementById('order-qty-input').value, m.spec.baseDecimals);
      let priceTicks;
      let ioc = false;
      if (state.orderType === 'Market') {
        const opp = state.orderSide === Side.Bid ? m.engine.book.bestAsk() : m.engine.book.bestBid();
        if (!opp) throw new Error('No opposite liquidity available for Market order');
        // Sweep aggressively up to 5% through book
        priceTicks = state.orderSide === Side.Bid
          ? (opp.priceTicks * 105n) / 100n
          : (opp.priceTicks * 95n) / 100n;
        ioc = true;
      } else {
        priceTicks = parseDecimalToAtomic(document.getElementById('order-price-input').value, m.spec.priceDecimals);
      }

      const res = m.engine.submitOrder(
        {
          accountId: TRADER_ID,
          side: state.orderSide,
          priceTicks,
          qtyAtomic,
          ioc,
        },
        stp,
      );

      for (const f of res.fills) {
        m.recordTradeIntoCandles(f.priceTicks, f.qtyAtomic);
      }

      const filled = res.fills.reduce((acc, f) => acc + f.qtyAtomic, 0n);
      const msg = `Submitted: ${res.fills.length} fill(s) (${formatScaled(filled, m.spec.baseDecimals)} ${m.spec.baseAsset}), ${res.cancelledResting.length} STP cancelled${res.restingOrder ? ', resting on book' : ''}.`;
      fb.textContent = msg;
      fb.className = 'inline-feedback ok';
      showToast(msg);
      renderAll();
    } catch (err) {
      fb.textContent = err.message;
      fb.className = 'inline-feedback err';
      showToast(err.message, 'err');
    }
  });

  // Dock Tabs + Cancel Order button delegation
  document.querySelectorAll('.dock-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      state.activeDockTab = btn.dataset.dock;
      document.querySelectorAll('.dock-tab').forEach((b) => b.classList.toggle('active', b === btn));
      renderDock();
    });
  });

  document.getElementById('dock-content').addEventListener('click', (e) => {
    const cancelBtn = e.target.closest('.cancel-order-btn');
    if (!cancelBtn) return;
    const orderId = cancelBtn.dataset.orderId;
    try {
      activeMarket().engine.cancelOrder(orderId);
      showToast(`Cancelled resting order ${orderId}`);
      renderAll();
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  // View 2: FROST Custody & Withdrawals
  const updateDraftPreview = () => renderCustodyView();
  document.getElementById('wd-amount').addEventListener('input', updateDraftPreview);
  document.getElementById('wd-nonce').addEventListener('input', updateDraftPreview);
  document.getElementById('wd-custom-dest').addEventListener('input', updateDraftPreview);
  document.getElementById('wd-dest-select').addEventListener('change', (e) => {
    document.getElementById('wd-custom-dest-wrap').classList.toggle('hidden', e.target.value !== '__custom__');
    updateDraftPreview();
  });

  const setCustodyError = (msg) => {
    const banner = document.getElementById('custody-error-banner');
    if (!msg) {
      banner.classList.add('hidden');
      banner.textContent = '';
    } else {
      banner.classList.remove('hidden');
      banner.textContent = msg;
    }
  };

  document.getElementById('submit-wd-btn').addEventListener('click', () => {
    const m = activeMarket();
    setCustodyError('');
    try {
      const draft = getBuilderIntentDraft();
      const rec = m.custody.submitWithdrawalIntent(draft);
      state.activeIntentId = rec.intent.intentId;
      state.nextWdNonce = Number(draft.nonce) + 1;
      document.getElementById('wd-nonce').value = String(state.nextWdNonce);
      showToast(`Escrow locked for ${rec.intent.intentId}`);
      renderAll();
    } catch (err) {
      setCustodyError(err.message);
      showToast(err.message, 'err');
      renderAll();
    }
  });

  document.getElementById('test-unfunded-wd-btn').addEventListener('click', () => {
    const m = activeMarket();
    setCustodyError('');
    const oversizedAtomic = 999_999n * m.spec.baseScale;
    const testNonce = BigInt(state.nextWdNonce + 500);
    // Keep within velocity cap if needed? Actually test insufficient balance within velocity cap if trader balance < velocityCap,
    // or temporarily use amount = traderBalance + 1n (which is <= velocityCap or close to it).
    const traderBal = m.engine.baseLedger.getBalance(baseAccountId(TRADER_ID));
    const velRem = m.custody.getVelocityStatus().remaining;
    const testAmt = velRem > 0n && traderBal + 1n <= velRem ? traderBal + 1n : (velRem > 0n ? velRem : oversizedAtomic);
    try {
      m.custody.submitWithdrawalIntent({
        intentId: `wd-unfunded-${testNonce}`,
        accountId: TRADER_ID,
        asset: m.spec.baseAsset,
        amountAtomic: testAmt,
        destination: DEFAULT_ALLOWLIST[0],
        nonce: testNonce,
      });
    } catch (err) {
      setCustodyError(`Verified Rollback: ${err.message}`);
      showToast('Unfunded withdrawal rejected & rolled back cleanly', 'warn');
      renderAll();
    }
  });

  document.querySelectorAll('.approver-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!state.activeIntentId) return;
      setCustodyError('');
      try {
        const rec = activeMarket().custody.approveIntent(state.activeIntentId, btn.dataset.approver);
        showToast(`${btn.dataset.approver} approved ${rec.intent.intentId} (${rec.status})`);
        renderAll();
      } catch (err) {
        setCustodyError(err.message);
        showToast(err.message, 'err');
      }
    });
  });

  document.getElementById('frost-r1-btn').addEventListener('click', () => {
    if (!state.activeIntentId) return;
    setCustodyError('');
    try {
      const rec = activeMarket().custody.round1Commit(state.activeIntentId);
      showToast(`Round 1 commitments generated for ${rec.sessionId}`);
      renderAll();
    } catch (err) {
      setCustodyError(err.message);
      showToast(err.message, 'err');
    }
  });

  document.getElementById('frost-r2-btn').addEventListener('click', () => {
    if (!state.activeIntentId) return;
    setCustodyError('');
    try {
      const receipt = activeMarket().custody.round2Sign(state.activeIntentId);
      showToast(`Round 2 FROST signature produced & nonces consumed (${receipt.signatureHex.slice(0, 12)}…)`);
      renderAll();
    } catch (err) {
      setCustodyError(err.message);
      showToast(err.message, 'err');
    }
  });

  document.getElementById('frost-reuse-btn').addEventListener('click', () => {
    if (!state.activeIntentId) return;
    try {
      activeMarket().custody.round2Sign(state.activeIntentId);
    } catch (err) {
      setCustodyError(`Anti-Reuse Enforced: ${err.message}`);
      showToast('Nonce reuse attack blocked cleanly', 'warn');
      renderAll();
    }
  });

  document.getElementById('frost-broadcast-btn').addEventListener('click', () => {
    if (!state.activeIntentId) return;
    setCustodyError('');
    try {
      const rec = activeMarket().custody.broadcastSimulated(state.activeIntentId);
      showToast(`Simulated broadcast settled for ${rec.intent.intentId}`);
      renderAll();
    } catch (err) {
      setCustodyError(err.message);
      showToast(err.message, 'err');
    }
  });

  document.getElementById('custody-intents-table').addEventListener('click', (e) => {
    const row = e.target.closest('tr[data-intent-id]');
    if (!row) return;
    state.activeIntentId = row.dataset.intentId;
    document.getElementById('api-wd-intent-id').value = row.dataset.intentId;
    renderCustodyView();
  });

  // View 2: Optional Loopback API signed custody actions
  document.getElementById('custody-api-toggle').addEventListener('change', (e) => {
    document.getElementById('custody-api-controls').classList.toggle('hidden', !e.target.checked);
  });

  document.getElementById('api-create-acct-btn').addEventListener('click', () => {
    const accountId = document.getElementById('api-wd-account').value.trim();
    const asset = document.getElementById('api-wd-asset').value.trim() || 'SYN_BTC';
    runCustodyApiAction('/v1/accounts', () => apiClient.createAccount({ accountId, asset }));
  });

  document.getElementById('api-deposit-btn').addEventListener('click', () => {
    const accountId = document.getElementById('api-wd-account').value.trim();
    const asset = document.getElementById('api-wd-asset').value.trim() || 'SYN_BTC';
    const amountAtomic = parseInt(document.getElementById('api-wd-deposit').value || '0', 10);
    runCustodyApiAction('/v1/deposits', () =>
      apiClient.deposit({ accountId, asset, amountAtomic }),
    );
  });

  document.getElementById('api-req-wd-btn').addEventListener('click', async () => {
    const draft = getBuilderIntentDraft();
    const accountId = document.getElementById('api-wd-account').value.trim() || draft.accountId;
    const asset = document.getElementById('api-wd-asset').value.trim() || draft.asset;
    const intent = {
      intentId: document.getElementById('api-wd-intent-id').value.trim() || draft.intentId,
      accountId,
      asset,
      amountAtomic: draft.amountAtomic,
      destination: draft.destination,
      nonce: draft.nonce,
    };
    const res = await runCustodyApiAction('/v1/withdrawals', () =>
      apiClient.requestWithdrawal({ intent }),
    );
    if (res?.ok && res.data?.intent_id) {
      document.getElementById('api-wd-intent-id').value = res.data.intent_id;
    }
  });

  document.getElementById('api-approve-wd-btn').addEventListener('click', () => {
    const intentId = document.getElementById('api-wd-intent-id').value.trim() || getBuilderIntentDraft().intentId;
    const approver = document.getElementById('api-wd-approver').value;
    runCustodyApiAction(`/v1/withdrawals/${intentId}/approve`, () =>
      apiClient.approveWithdrawal(intentId, { approver }),
    );
  });

  // View 3: Ledger, AuditBus & Loopback API
  document.getElementById('audit-verify-btn').addEventListener('click', () => {
    const check = state.auditBus.verifyChain();
    renderLedgerView();
    showToast(
      check.valid ? `AuditBus chain verified (${state.auditBus.events.length} events)` : check.reason,
      check.valid ? 'ok' : 'err',
    );
  });

  document.getElementById('audit-tamper-btn').addEventListener('click', () => {
    try {
      const ev = state.auditBus.simulateTamper();
      renderAll();
      showToast(`Tampered payload at seq #${ev.seq} — run Verify Chain or inspect scorecard`, 'err');
    } catch (err) {
      showToast(err.message, 'err');
    }
  });

  document.getElementById('audit-restore-btn').addEventListener('click', () => {
    state.auditBus.restoreTamper();
    renderAll();
    showToast('Restored original AuditBus payload — chain valid again');
  });

  document.getElementById('api-poll-btn').addEventListener('click', () => {
    pollLoopbackApi({ silent: false });
  });

  document.getElementById('api-relay-btn').addEventListener('click', () => {
    triggerAuditRelay();
  });

  document.getElementById('api-autopoll-btn').addEventListener('click', (e) => {
    if (state.autoPollTimerId) {
      clearInterval(state.autoPollTimerId);
      state.autoPollTimerId = null;
      e.target.textContent = 'Auto-Poll: Off';
    } else {
      pollLoopbackApi({ silent: true });
      state.autoPollTimerId = setInterval(() => pollLoopbackApi({ silent: true }), 4000);
      e.target.textContent = 'Auto-Poll: On (4s)';
    }
  });
}

// ============================================================================
// Bootstrap
// ============================================================================

function start() {
  const canvas = document.getElementById('market-chart');
  chartRenderer = new ChartRenderer(canvas, {
    onCrosshairMove: (info) => {
      const m = activeMarket();
      if (!info || !m) return;
      const pd = m.spec.priceDecimals;
      document.getElementById('ma7-val').textContent = info.ma7 !== null ? info.ma7.toFixed(pd) : '--';
      document.getElementById('ma25-val').textContent = info.ma25 !== null ? info.ma25.toFixed(pd) : '--';
    },
  });

  bindEvents();
  initSimulation(DEFAULT_SEED);

  state.mmTimerId = setInterval(() => {
    if (!state.mmRunning) return;
    activeMarket().stepMarketMaker();
    renderAll();
  }, 1600);

  state.testnetTimerId = setInterval(() => {
    if (state.activeView === 'testnet') refreshTestnet({ silent: true });
  }, 15000);
}

start();
