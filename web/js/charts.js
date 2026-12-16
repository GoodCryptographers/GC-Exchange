/**
 * GC-EXCHANGE HiDPI Canvas Chart Renderer (Zero External Dependencies)
 *
 * Renders:
 *  - Mode 'candles': Candlesticks, Volume histogram, MA7 & MA25 moving averages,
 *    right price axis, bottom time axis, and interactive mouseover crosshair + OHLCV tooltip.
 *  - Mode 'depth': Cumulative Bid / Ask order book depth step curves around mid-price
 *    with interactive hover readout.
 */

import { formatScaled } from './engine.js';

const COLORS = {
  bg: '#121519',
  grid: '#1d222b',
  axisText: '#7a8599',
  crosshair: '#475569',
  up: '#00c087',
  upAlpha: 'rgba(0, 192, 135, 0.22)',
  upVol: 'rgba(0, 192, 135, 0.35)',
  down: '#f6465d',
  downAlpha: 'rgba(246, 70, 93, 0.22)',
  downVol: 'rgba(246, 70, 93, 0.35)',
  ma7: '#f0b90b',
  ma25: '#3b82f6',
  pillText: '#ffffff',
  tooltipBg: 'rgba(17, 21, 27, 0.94)',
  tooltipBorder: '#2b3240',
};

export class ChartRenderer {
  constructor(canvas, { onCrosshairMove = null } = {}) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d');
    this.onCrosshairMove = onCrosshairMove;
    this.mode = 'candles';
    this.candles = [];
    this.depth = { asks: [], bids: [] };
    this.pairSpec = null;
    this.hover = null; // { x, y } in CSS pixels
    this.width = 0;
    this.height = 0;
    this.dpr = 1;

    this._resizeObserver = new ResizeObserver(() => this.resize());
    if (canvas.parentElement) {
      this._resizeObserver.observe(canvas.parentElement);
    }

    this._onMouseMove = (e) => {
      const rect = this.canvas.getBoundingClientRect();
      this.hover = { x: e.clientX - rect.left, y: e.clientY - rect.top };
      this.draw();
    };
    this._onMouseLeave = () => {
      this.hover = null;
      if (this.onCrosshairMove) this.onCrosshairMove(null);
      this.draw();
    };

    canvas.addEventListener('mousemove', this._onMouseMove);
    canvas.addEventListener('mouseleave', this._onMouseLeave);
    this.resize();
  }

  destroy() {
    this._resizeObserver.disconnect();
    this.canvas.removeEventListener('mousemove', this._onMouseMove);
    this.canvas.removeEventListener('mouseleave', this._onMouseLeave);
  }

  resize() {
    const parent = this.canvas.parentElement;
    if (!parent) return;
    const rect = parent.getBoundingClientRect();
    this.width = Math.max(320, Math.floor(rect.width));
    this.height = Math.max(220, Math.floor(rect.height));
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);

    this.canvas.width = Math.floor(this.width * this.dpr);
    this.canvas.height = Math.floor(this.height * this.dpr);
    this.canvas.style.width = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;
    this.draw();
  }

  setMode(mode) {
    this.mode = mode === 'depth' ? 'depth' : 'candles';
    this.draw();
  }

  setData({ candles, depth, pairSpec }) {
    if (candles !== undefined) this.candles = candles;
    if (depth !== undefined) this.depth = depth;
    if (pairSpec !== undefined) this.pairSpec = pairSpec;
    this.draw();
  }

  draw() {
    if (!this.ctx || this.width <= 0 || this.height <= 0 || !this.pairSpec) return;
    const ctx = this.ctx;
    ctx.save();
    ctx.scale(this.dpr, this.dpr);

    ctx.fillStyle = COLORS.bg;
    ctx.fillRect(0, 0, this.width, this.height);

    if (this.mode === 'depth') {
      this._drawDepth(ctx);
    } else {
      this._drawCandles(ctx);
    }

    ctx.restore();
  }

  _computeMA(values, period) {
    const out = new Array(values.length).fill(null);
    let sum = 0;
    for (let i = 0; i < values.length; i++) {
      sum += values[i];
      if (i >= period) sum -= values[i - period];
      if (i >= period - 1) out[i] = sum / period;
    }
    return out;
  }

  _drawCandles(ctx) {
    const padLeft = 10;
    const padRight = 82;
    const padTop = 16;
    const padBottom = 24;
    const plotW = Math.max(60, this.width - padLeft - padRight);
    const totalPlotH = Math.max(80, this.height - padTop - padBottom);
    const volH = Math.floor(totalPlotH * 0.2);
    const priceH = totalPlotH - volH - 8;
    const volTop = padTop + priceH + 8;

    const bars = this.candles.slice(-72);
    if (bars.length === 0) {
      ctx.fillStyle = COLORS.axisText;
      ctx.font = '12px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText('Awaiting synthetic candles...', padLeft + 12, padTop + 28);
      return;
    }

    const priceScaleNum = Number(this.pairSpec.priceScale);
    const baseScaleNum = Number(this.pairSpec.baseScale);
    const closes = bars.map((b) => Number(b.close) / priceScaleNum);
    const ma7 = this._computeMA(closes, 7);
    const ma25 = this._computeMA(closes, 25);

    let minP = Infinity;
    let maxP = -Infinity;
    let maxVol = 0;
    for (let i = 0; i < bars.length; i++) {
      const lo = Number(bars[i].low) / priceScaleNum;
      const hi = Number(bars[i].high) / priceScaleNum;
      const v = Number(bars[i].volume) / baseScaleNum;
      if (lo < minP) minP = lo;
      if (hi > maxP) maxP = hi;
      if (ma7[i] !== null) {
        minP = Math.min(minP, ma7[i]);
        maxP = Math.max(maxP, ma7[i]);
      }
      if (ma25[i] !== null) {
        minP = Math.min(minP, ma25[i]);
        maxP = Math.max(maxP, ma25[i]);
      }
      if (v > maxVol) maxVol = v;
    }

    const range = Math.max(maxP - minP, minP * 0.002 || 1);
    minP -= range * 0.08;
    maxP += range * 0.08;
    const spanP = maxP - minP;
    if (maxVol <= 0) maxVol = 1;

    const yForPrice = (p) => padTop + ((maxP - p) / spanP) * priceH;
    const stepX = plotW / bars.length;
    const bodyW = Math.max(3, Math.min(12, Math.floor(stepX * 0.66)));

    // Grid lines & right-axis price labels
    ctx.strokeStyle = COLORS.grid;
    ctx.lineWidth = 1;
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.fillStyle = COLORS.axisText;
    ctx.textAlign = 'left';

    const gridRows = 5;
    for (let r = 0; r <= gridRows; r++) {
      const y = Math.round(padTop + (priceH * r) / gridRows) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();

      const priceVal = maxP - (spanP * r) / gridRows;
      const ticks = BigInt(Math.round(priceVal * priceScaleNum));
      ctx.fillText(
        formatScaled(ticks, this.pairSpec.priceDecimals),
        padLeft + plotW + 6,
        y + 4,
      );
    }

    // Vertical time grid + labels
    const timeStep = Math.max(1, Math.floor(bars.length / 6));
    ctx.textAlign = 'center';
    for (let i = 0; i < bars.length; i += timeStep) {
      const cx = Math.round(padLeft + i * stepX + stepX / 2) + 0.5;
      ctx.strokeStyle = COLORS.grid;
      ctx.beginPath();
      ctx.moveTo(cx, padTop);
      ctx.lineTo(cx, padTop + totalPlotH);
      ctx.stroke();
      ctx.fillStyle = COLORS.axisText;
      ctx.fillText(bars[i].label, cx, padTop + totalPlotH + 15);
    }

    // Volume bars + Candlesticks
    for (let i = 0; i < bars.length; i++) {
      const b = bars[i];
      const o = Number(b.open) / priceScaleNum;
      const h = Number(b.high) / priceScaleNum;
      const l = Number(b.low) / priceScaleNum;
      const c = Number(b.close) / priceScaleNum;
      const v = Number(b.volume) / baseScaleNum;
      const isUp = c >= o;

      const cx = padLeft + i * stepX + stepX / 2;
      const bx = Math.round(cx - bodyW / 2);

      // Volume
      const vh = Math.max(1, (v / maxVol) * (volH - 4));
      ctx.fillStyle = isUp ? COLORS.upVol : COLORS.downVol;
      ctx.fillRect(bx, volTop + volH - vh, bodyW, vh);

      // Wick
      const yHigh = yForPrice(h);
      const yLow = yForPrice(l);
      ctx.strokeStyle = isUp ? COLORS.up : COLORS.down;
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(Math.round(cx) + 0.5, yHigh);
      ctx.lineTo(Math.round(cx) + 0.5, yLow);
      ctx.stroke();

      // Body
      const yOpen = yForPrice(o);
      const yClose = yForPrice(c);
      const topY = Math.min(yOpen, yClose);
      const rectH = Math.max(1.5, Math.abs(yClose - yOpen));
      ctx.fillStyle = isUp ? COLORS.up : COLORS.down;
      ctx.fillRect(bx, topY, bodyW, rectH);
    }

    // MA7 & MA25 lines
    this._drawLine(ctx, ma7, stepX, padLeft, yForPrice, COLORS.ma7);
    this._drawLine(ctx, ma25, stepX, padLeft, yForPrice, COLORS.ma25);

    // Last price horizontal dashed line & pill
    const lastBar = bars[bars.length - 1];
    const lastClose = Number(lastBar.close) / priceScaleNum;
    const lastOpen = Number(lastBar.open) / priceScaleNum;
    const lastY = Math.max(padTop + 8, Math.min(padTop + priceH - 8, yForPrice(lastClose)));
    const lastColor = lastClose >= lastOpen ? COLORS.up : COLORS.down;

    ctx.save();
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = lastColor;
    ctx.beginPath();
    ctx.moveTo(padLeft, Math.round(lastY) + 0.5);
    ctx.lineTo(padLeft + plotW, Math.round(lastY) + 0.5);
    ctx.stroke();
    ctx.restore();

    ctx.fillStyle = lastColor;
    ctx.fillRect(padLeft + plotW + 2, lastY - 9, padRight - 4, 18);
    ctx.fillStyle = COLORS.pillText;
    ctx.textAlign = 'left';
    ctx.font = 'bold 11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.fillText(
      formatScaled(lastBar.close, this.pairSpec.priceDecimals),
      padLeft + plotW + 6,
      lastY + 4,
    );

    // Interactive Crosshair & OHLCV Tooltip
    const latestIdx = bars.length - 1;
    let activeIdx = latestIdx;

    if (
      this.hover &&
      this.hover.x >= padLeft &&
      this.hover.x <= padLeft + plotW &&
      this.hover.y >= padTop &&
      this.hover.y <= padTop + totalPlotH
    ) {
      const idx = Math.max(0, Math.min(bars.length - 1, Math.floor((this.hover.x - padLeft) / stepX)));
      activeIdx = idx;
      const cx = Math.round(padLeft + idx * stepX + stepX / 2) + 0.5;
      const cy = Math.round(this.hover.y) + 0.5;

      ctx.save();
      ctx.setLineDash([3, 3]);
      ctx.strokeStyle = COLORS.crosshair;
      ctx.beginPath();
      ctx.moveTo(cx, padTop);
      ctx.lineTo(cx, padTop + totalPlotH);
      ctx.moveTo(padLeft, cy);
      ctx.lineTo(padLeft + plotW, cy);
      ctx.stroke();
      ctx.restore();

      const hoveredBar = bars[idx];
      this._drawOhlcvTooltip(ctx, hoveredBar, ma7[idx], ma25[idx], padLeft + 8, padTop + 6);
    }

    if (this.onCrosshairMove) {
      const activeBar = bars[activeIdx];
      this.onCrosshairMove({
        bar: activeBar,
        ma7: ma7[activeIdx],
        ma25: ma25[activeIdx],
        isHovered: activeIdx !== latestIdx || Boolean(this.hover),
      });
    }
  }

  _drawLine(ctx, series, stepX, padLeft, yForPrice, color) {
    ctx.save();
    ctx.strokeStyle = color;
    ctx.lineWidth = 1.4;
    ctx.beginPath();
    let started = false;
    for (let i = 0; i < series.length; i++) {
      if (series[i] === null) continue;
      const x = padLeft + i * stepX + stepX / 2;
      const y = yForPrice(series[i]);
      if (!started) {
        ctx.moveTo(x, y);
        started = true;
      } else {
        ctx.lineTo(x, y);
      }
    }
    ctx.stroke();
    ctx.restore();
  }

  _drawOhlcvTooltip(ctx, bar, ma7Val, ma25Val, x, y) {
    const pd = this.pairSpec.priceDecimals;
    const bd = this.pairSpec.baseDecimals;
    const ma7Str = ma7Val !== null ? ma7Val.toFixed(pd) : '--';
    const ma25Str = ma25Val !== null ? ma25Val.toFixed(pd) : '--';
    const line1 = `${bar.label}  O:${formatScaled(bar.open, pd)}  H:${formatScaled(bar.high, pd)}  L:${formatScaled(bar.low, pd)}  C:${formatScaled(bar.close, pd)}`;
    const line2 = `Vol:${formatScaled(bar.volume, bd)} ${this.pairSpec.baseAsset}   MA7:${ma7Str}   MA25:${ma25Str}`;

    ctx.save();
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    const w = Math.max(ctx.measureText(line1).width, ctx.measureText(line2).width) + 18;
    const h = 40;
    ctx.fillStyle = COLORS.tooltipBg;
    ctx.strokeStyle = COLORS.tooltipBorder;
    ctx.lineWidth = 1;
    ctx.fillRect(x, y, w, h);
    ctx.strokeRect(x + 0.5, y + 0.5, w, h);

    ctx.textAlign = 'left';
    ctx.fillStyle = bar.close >= bar.open ? COLORS.up : COLORS.down;
    ctx.fillText(line1, x + 9, y + 15);
    ctx.fillStyle = '#cbd5e1';
    ctx.fillText(line2, x + 9, y + 31);
    ctx.restore();
  }

  _drawDepth(ctx) {
    const padLeft = 16;
    const padRight = 16;
    const padTop = 22;
    const padBottom = 26;
    const plotW = Math.max(80, this.width - padLeft - padRight);
    const plotH = Math.max(80, this.height - padTop - padBottom);

    const bids = [...(this.depth.bids || [])].sort((a, b) => (a.priceTicks > b.priceTicks ? -1 : 1));
    const asks = [...(this.depth.asks || [])].sort((a, b) => (a.priceTicks < b.priceTicks ? -1 : 1));

    if (bids.length === 0 && asks.length === 0) {
      ctx.fillStyle = COLORS.axisText;
      ctx.font = '12px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText('Order book is empty', padLeft + 12, padTop + 28);
      return;
    }

    const priceScaleNum = Number(this.pairSpec.priceScale);
    const baseScaleNum = Number(this.pairSpec.baseScale);

    // Build cumulative arrays
    const bidPts = [];
    let cumBid = 0;
    for (const b of bids) {
      cumBid += Number(b.qtyAtomic) / baseScaleNum;
      bidPts.push({ price: Number(b.priceTicks) / priceScaleNum, priceTicks: b.priceTicks, cum: cumBid });
    }
    bidPts.reverse(); // ascending price left->mid

    const askPts = [];
    let cumAsk = 0;
    for (const a of asks) {
      cumAsk += Number(a.qtyAtomic) / baseScaleNum;
      askPts.push({ price: Number(a.priceTicks) / priceScaleNum, priceTicks: a.priceTicks, cum: cumAsk });
    }

    const minPrice = bidPts.length ? bidPts[0].price : askPts[0].price * 0.99;
    const maxPrice = askPts.length ? askPts[askPts.length - 1].price : bidPts[bidPts.length - 1].price * 1.01;
    const spanPrice = Math.max(maxPrice - minPrice, 0.01);
    const maxCum = Math.max(cumBid, cumAsk, 0.1) * 1.12;

    const xForPrice = (p) => padLeft + ((p - minPrice) / spanPrice) * plotW;
    const yForCum = (c) => padTop + plotH - (c / maxCum) * plotH;

    // Grid
    ctx.strokeStyle = COLORS.grid;
    ctx.lineWidth = 1;
    for (let r = 0; r <= 4; r++) {
      const y = Math.round(padTop + (plotH * r) / 4) + 0.5;
      ctx.beginPath();
      ctx.moveTo(padLeft, y);
      ctx.lineTo(padLeft + plotW, y);
      ctx.stroke();
    }

    // Bid fill & step line
    if (bidPts.length > 0) {
      ctx.beginPath();
      ctx.moveTo(xForPrice(bidPts[0].price), padTop + plotH);
      for (let i = 0; i < bidPts.length; i++) {
        const x = xForPrice(bidPts[i].price);
        const y = yForCum(bidPts[i].cum);
        ctx.lineTo(x, y);
        if (i + 1 < bidPts.length) {
          ctx.lineTo(xForPrice(bidPts[i + 1].price), y);
        }
      }
      ctx.lineTo(xForPrice(bidPts[bidPts.length - 1].price), padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = COLORS.upAlpha;
      ctx.fill();

      ctx.beginPath();
      for (let i = 0; i < bidPts.length; i++) {
        const x = xForPrice(bidPts[i].price);
        const y = yForCum(bidPts[i].cum);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
        if (i + 1 < bidPts.length) {
          ctx.lineTo(xForPrice(bidPts[i + 1].price), y);
        }
      }
      ctx.strokeStyle = COLORS.up;
      ctx.lineWidth = 1.8;
      ctx.stroke();
    }

    // Ask fill & step line
    if (askPts.length > 0) {
      ctx.beginPath();
      ctx.moveTo(xForPrice(askPts[0].price), padTop + plotH);
      for (let i = 0; i < askPts.length; i++) {
        const x = xForPrice(askPts[i].price);
        const y = yForCum(askPts[i].cum);
        ctx.lineTo(x, y);
        if (i + 1 < askPts.length) {
          ctx.lineTo(xForPrice(askPts[i + 1].price), y);
        }
      }
      ctx.lineTo(xForPrice(askPts[askPts.length - 1].price), padTop + plotH);
      ctx.closePath();
      ctx.fillStyle = COLORS.downAlpha;
      ctx.fill();

      ctx.beginPath();
      for (let i = 0; i < askPts.length; i++) {
        const x = xForPrice(askPts[i].price);
        const y = yForCum(askPts[i].cum);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
        if (i + 1 < askPts.length) {
          ctx.lineTo(xForPrice(askPts[i + 1].price), y);
        }
      }
      ctx.strokeStyle = COLORS.down;
      ctx.lineWidth = 1.8;
      ctx.stroke();
    }

    // Bottom axis price ticks
    ctx.fillStyle = COLORS.axisText;
    ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
    ctx.textAlign = 'center';
    for (let k = 0; k <= 4; k++) {
      const p = minPrice + (spanPrice * k) / 4;
      const x = padLeft + (plotW * k) / 4;
      const ticks = BigInt(Math.round(p * priceScaleNum));
      ctx.fillText(formatScaled(ticks, this.pairSpec.priceDecimals), x, padTop + plotH + 16);
    }

    // Hover depth readout
    if (this.hover && this.hover.x >= padLeft && this.hover.x <= padLeft + plotW) {
      const hoverPrice = minPrice + ((this.hover.x - padLeft) / plotW) * spanPrice;
      const allPts = [...bidPts.map((p) => ({ ...p, side: 'Bid' })), ...askPts.map((p) => ({ ...p, side: 'Ask' }))];
      let nearest = allPts[0];
      let bestDist = Infinity;
      for (const pt of allPts) {
        const d = Math.abs(pt.price - hoverPrice);
        if (d < bestDist) {
          bestDist = d;
          nearest = pt;
        }
      }
      if (nearest) {
        const nx = xForPrice(nearest.price);
        const ny = yForCum(nearest.cum);
        ctx.save();
        ctx.setLineDash([3, 3]);
        ctx.strokeStyle = COLORS.crosshair;
        ctx.beginPath();
        ctx.moveTo(nx, padTop);
        ctx.lineTo(nx, padTop + plotH);
        ctx.stroke();
        ctx.restore();

        ctx.fillStyle = nearest.side === 'Bid' ? COLORS.up : COLORS.down;
        ctx.beginPath();
        ctx.arc(nx, ny, 4, 0, Math.PI * 2);
        ctx.fill();

        const label = `${nearest.side} @ ${formatScaled(nearest.priceTicks, this.pairSpec.priceDecimals)} · Cum: ${nearest.cum.toFixed(this.pairSpec.baseDecimals)} ${this.pairSpec.baseAsset}`;
        ctx.fillStyle = COLORS.tooltipBg;
        ctx.strokeStyle = COLORS.tooltipBorder;
        const tw = ctx.measureText(label).width + 16;
        const tx = Math.min(padLeft + plotW - tw, Math.max(padLeft + 4, nx - tw / 2));
        ctx.fillRect(tx, padTop + 4, tw, 24);
        ctx.strokeRect(tx + 0.5, padTop + 4.5, tw, 24);
        ctx.fillStyle = '#e2e8f0';
        ctx.textAlign = 'left';
        ctx.fillText(label, tx + 8, padTop + 20);
      }
    }
  }
}
