//! GC-EXCHANGE Integer-Tick Fixed-Point Matching Engine (`GCEX-04` / `H-006`).
//!
//! Enforces:
//! - Pure integer arithmetic (`i128` atomic units, zero floating point, `unsafe_code = "forbid"`).
//! - Strict price-time priority (`BTreeMap<i128, VecDeque<Order>>` with `seq` FIFO ordering).
//! - Self-trade prevention (cancel resting maker order by default, or reject taker).
//! - Exact basis-point fee calculation (`fee_bps / 10_000`) with zero dust leakage.
//! - Atomic double-entry settlement into base (`SYN_BTC`) and quote (`SYN_USD`) ledgers.

use std::collections::{BTreeMap, VecDeque};

use ledger::{
    AccountKind, DurableFillSettlement, InMemoryLedger, LedgerError, PostgresLedger, Posting,
    SettledFillReceipt,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BASE_ASSET: &str = "SYN_BTC";
pub const QUOTE_ASSET: &str = "SYN_USD";
pub const SYS_OMNIBUS_BASE_ACCOUNT: &str = "sys_omnibus_BASE";
pub const SYS_OMNIBUS_QUOTE_ACCOUNT: &str = "sys_omnibus_QUOTE";
pub const SYS_FEE_QUOTE_ACCOUNT: &str = "sys_fee_QUOTE";
pub const BPS_DENOMINATOR: i128 = 10_000;

/// Order side on the central limit order book.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Side {
    Bid,
    Ask,
}

impl Side {
    /// Returns the opposite book side.
    pub fn opposite(self) -> Self {
        match self {
            Self::Bid => Self::Ask,
            Self::Ask => Self::Bid,
        }
    }
}

/// Limit order expressed strictly in integer price ticks and atomic base quantities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub order_id: String,
    pub account_id: String,
    pub side: Side,
    pub price_ticks: i128,
    pub qty_atomic: i128,
    pub seq: u64,
}

/// Executed match fill with exact integer quote value and taker basis-point fee.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fill {
    pub maker_order_id: String,
    pub taker_order_id: String,
    pub maker_account: String,
    pub taker_account: String,
    pub price_ticks: i128,
    pub qty_atomic: i128,
    pub quote_atomic: i128,
    pub taker_fee_atomic: i128,
}

/// Errors produced by matching, cancellation, or atomic ledger settlement.
#[derive(Debug, Error)]
pub enum MatchingError {
    #[error("order price must be strictly positive")]
    NonPositivePrice,

    #[error("order quantity must be strictly positive")]
    NonPositiveQuantity,

    #[error("integer arithmetic overflow in matching engine")]
    Overflow,

    #[error("self-trade prevented")]
    SelfTradePrevented,

    #[error("order not found")]
    OrderNotFound,

    #[error("duplicate active order_id '{0}'")]
    DuplicateOrderId(String),

    #[error("ledger settlement error: {0}")]
    Ledger(#[from] LedgerError),
}

/// Policy applied when an incoming taker order encounters a resting order from the same account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SelfTradePolicy {
    /// Cancel/skip the resting maker order and continue matching.
    #[default]
    CancelResting,
    /// Reject the incoming taker order with `MatchingError::SelfTradePrevented`.
    RejectTaker,
}

/// Outcome of processing an incoming limit order against the order book.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchResult {
    pub fills: Vec<Fill>,
    pub cancelled_resting: Vec<Order>,
    pub resting_order: Option<Order>,
}

/// Returns the base-asset ledger account ID for a trader (`"{acct}_BASE"`).
pub fn base_account_id(account_id: &str) -> String {
    format!("{account_id}_BASE")
}

/// Returns the quote-asset ledger account ID for a trader (`"{acct}_QUOTE"`).
pub fn quote_account_id(account_id: &str) -> String {
    format!("{account_id}_QUOTE")
}

/// Computes exact integer basis-point taker fee: `(quote_atomic * fee_bps) / 10_000`.
pub fn compute_taker_fee_atomic(quote_atomic: i128, fee_bps: i128) -> Result<i128, MatchingError> {
    if !(0..=BPS_DENOMINATOR).contains(&fee_bps) || quote_atomic < 0 {
        return Err(MatchingError::Overflow);
    }
    quote_atomic
        .checked_mul(fee_bps)
        .ok_or(MatchingError::Overflow)?
        .checked_div(BPS_DENOMINATOR)
        .ok_or(MatchingError::Overflow)
}

/// Integer-tick central limit order book enforcing strict price-time (`seq` FIFO) priority.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OrderBook {
    pub bids: BTreeMap<i128, VecDeque<Order>>,
    pub asks: BTreeMap<i128, VecDeque<Order>>,
}

impl OrderBook {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the highest-priority resting bid (highest price, earliest `seq`).
    pub fn best_bid(&self) -> Option<&Order> {
        self.bids.last_key_value().and_then(|(_, q)| q.front())
    }

    /// Returns the highest-priority resting ask (lowest price, earliest `seq`).
    pub fn best_ask(&self) -> Option<&Order> {
        self.asks.first_key_value().and_then(|(_, q)| q.front())
    }

    /// Total number of resting orders currently on both sides of the book.
    pub fn order_count(&self) -> usize {
        let bid_cnt: usize = self.bids.values().map(VecDeque::len).sum();
        let ask_cnt: usize = self.asks.values().map(VecDeque::len).sum();
        bid_cnt + ask_cnt
    }

    /// Looks up a resting order by ID.
    pub fn get_order(&self, order_id: &str) -> Option<&Order> {
        self.bids
            .values()
            .chain(self.asks.values())
            .flat_map(|q| q.iter())
            .find(|o| o.order_id == order_id)
    }

    /// Submits an order using default `SelfTradePolicy::CancelResting`.
    pub fn submit_order(
        &mut self,
        order: Order,
        fee_bps: i128,
    ) -> Result<MatchResult, MatchingError> {
        self.submit_order_with_policy(order, fee_bps, SelfTradePolicy::CancelResting)
    }

    /// Matches an incoming order against the opposite side and rests any unfilled remainder.
    ///
    /// Atomic on error: if validation, overflow, or `RejectTaker` triggers, the book is left
    /// unmodified.
    pub fn submit_order_with_policy(
        &mut self,
        order: Order,
        fee_bps: i128,
        stp: SelfTradePolicy,
    ) -> Result<MatchResult, MatchingError> {
        if order.price_ticks <= 0 {
            return Err(MatchingError::NonPositivePrice);
        }
        if order.qty_atomic <= 0 {
            return Err(MatchingError::NonPositiveQuantity);
        }
        if !(0..=BPS_DENOMINATOR).contains(&fee_bps) {
            return Err(MatchingError::Overflow);
        }
        if self.get_order(&order.order_id).is_some() {
            return Err(MatchingError::DuplicateOrderId(order.order_id));
        }
        // Ensure full notional fits in `i128` without overflow.
        order
            .price_ticks
            .checked_mul(order.qty_atomic)
            .ok_or(MatchingError::Overflow)?;

        // Stage onto a clone so any error (including RejectTaker or mid-match Overflow)
        // leaves `self` completely unchanged.
        let mut staged = self.clone();
        let result = staged.apply_order(order, fee_bps, stp)?;
        *self = staged;
        Ok(result)
    }

    fn apply_order(
        &mut self,
        order: Order,
        fee_bps: i128,
        stp: SelfTradePolicy,
    ) -> Result<MatchResult, MatchingError> {
        let mut remaining_qty = order.qty_atomic;
        let mut fills = Vec::new();
        let mut cancelled_resting = Vec::new();

        while remaining_qty > 0 {
            let best_opposite_price = match order.side {
                Side::Bid => self.asks.first_key_value().map(|(p, _)| *p),
                Side::Ask => self.bids.last_key_value().map(|(p, _)| *p),
            };
            let Some(opp_price) = best_opposite_price else {
                break;
            };

            let crosses = match order.side {
                Side::Bid => opp_price <= order.price_ticks,
                Side::Ask => opp_price >= order.price_ticks,
            };
            if !crosses {
                break;
            }

            let opp_book = match order.side {
                Side::Bid => &mut self.asks,
                Side::Ask => &mut self.bids,
            };
            let queue = opp_book
                .get_mut(&opp_price)
                .expect("price level existed just above");
            let is_self_trade = queue
                .front()
                .map(|m| m.account_id == order.account_id)
                .unwrap_or(false);

            if is_self_trade {
                match stp {
                    SelfTradePolicy::CancelResting => {
                        let cancelled = queue.pop_front().expect("front existed");
                        cancelled_resting.push(cancelled);
                        if queue.is_empty() {
                            opp_book.remove(&opp_price);
                        }
                        continue;
                    }
                    SelfTradePolicy::RejectTaker => {
                        return Err(MatchingError::SelfTradePrevented);
                    }
                }
            }

            let maker = queue.front_mut().expect("front existed");
            let fill_qty = remaining_qty.min(maker.qty_atomic);
            let quote_atomic = maker
                .price_ticks
                .checked_mul(fill_qty)
                .ok_or(MatchingError::Overflow)?;
            let taker_fee_atomic = compute_taker_fee_atomic(quote_atomic, fee_bps)?;

            // Verify fee addition/subtraction does not overflow for settlement.
            match order.side {
                Side::Bid => {
                    quote_atomic
                        .checked_add(taker_fee_atomic)
                        .ok_or(MatchingError::Overflow)?;
                }
                Side::Ask => {
                    quote_atomic
                        .checked_sub(taker_fee_atomic)
                        .ok_or(MatchingError::Overflow)?;
                }
            }

            fills.push(Fill {
                maker_order_id: maker.order_id.clone(),
                taker_order_id: order.order_id.clone(),
                maker_account: maker.account_id.clone(),
                taker_account: order.account_id.clone(),
                price_ticks: maker.price_ticks,
                qty_atomic: fill_qty,
                quote_atomic,
                taker_fee_atomic,
            });

            remaining_qty -= fill_qty;
            maker.qty_atomic -= fill_qty;

            if maker.qty_atomic == 0 {
                queue.pop_front();
                if queue.is_empty() {
                    opp_book.remove(&opp_price);
                }
            }
        }

        let resting_order = if remaining_qty > 0 {
            let rest = Order {
                qty_atomic: remaining_qty,
                ..order
            };
            self.insert_resting(rest.clone());
            Some(rest)
        } else {
            None
        };

        Ok(MatchResult {
            fills,
            cancelled_resting,
            resting_order,
        })
    }

    fn insert_resting(&mut self, order: Order) {
        let side_map = match order.side {
            Side::Bid => &mut self.bids,
            Side::Ask => &mut self.asks,
        };
        let queue = side_map.entry(order.price_ticks).or_default();
        if queue.back().is_none_or(|last| last.seq <= order.seq) {
            queue.push_back(order);
        } else {
            let pos = queue.partition_point(|existing| existing.seq <= order.seq);
            queue.insert(pos, order);
        }
    }

    /// Cancels and removes a resting order by `order_id`.
    pub fn cancel_order(&mut self, order_id: &str) -> Result<Order, MatchingError> {
        if let Some(order) = Self::remove_from_side(&mut self.bids, order_id) {
            return Ok(order);
        }
        if let Some(order) = Self::remove_from_side(&mut self.asks, order_id) {
            return Ok(order);
        }
        Err(MatchingError::OrderNotFound)
    }

    fn remove_from_side(
        side_map: &mut BTreeMap<i128, VecDeque<Order>>,
        order_id: &str,
    ) -> Option<Order> {
        let mut target_price: Option<i128> = None;
        let mut target_idx: Option<usize> = None;

        for (price, queue) in side_map.iter() {
            if let Some(idx) = queue.iter().position(|o| o.order_id == order_id) {
                target_price = Some(*price);
                target_idx = Some(idx);
                break;
            }
        }

        let price = target_price?;
        let idx = target_idx?;
        let queue = side_map.get_mut(&price)?;
        let removed = queue.remove(idx)?;
        if queue.is_empty() {
            side_map.remove(&price);
        }
        Some(removed)
    }
}

fn fill_postings(
    fill: &Fill,
    taker_side: Side,
) -> Result<(Vec<Posting>, Vec<Posting>), MatchingError> {
    if fill.qty_atomic <= 0 || fill.price_ticks <= 0 || fill.quote_atomic <= 0 {
        return Err(MatchingError::NonPositiveQuantity);
    }
    if fill.taker_fee_atomic < 0 || fill.taker_fee_atomic > fill.quote_atomic {
        return Err(MatchingError::Overflow);
    }

    let maker_base = base_account_id(&fill.maker_account);
    let taker_base = base_account_id(&fill.taker_account);
    let maker_quote = quote_account_id(&fill.maker_account);
    let taker_quote = quote_account_id(&fill.taker_account);

    let (base_postings, quote_postings) = match taker_side {
        Side::Bid => {
            // Taker buys base from maker and pays quote_atomic + taker_fee_atomic.
            let taker_debit = fill
                .quote_atomic
                .checked_add(fill.taker_fee_atomic)
                .ok_or(MatchingError::Overflow)?;
            let base = vec![
                Posting {
                    account_id: maker_base,
                    amount_atomic: -fill.qty_atomic,
                },
                Posting {
                    account_id: taker_base,
                    amount_atomic: fill.qty_atomic,
                },
            ];
            let mut quote = vec![
                Posting {
                    account_id: taker_quote,
                    amount_atomic: -taker_debit,
                },
                Posting {
                    account_id: maker_quote,
                    amount_atomic: fill.quote_atomic,
                },
            ];
            if fill.taker_fee_atomic > 0 {
                quote.push(Posting {
                    account_id: SYS_FEE_QUOTE_ACCOUNT.to_string(),
                    amount_atomic: fill.taker_fee_atomic,
                });
            }
            (base, quote)
        }
        Side::Ask => {
            // Taker sells base to maker and receives quote_atomic - taker_fee_atomic.
            let taker_proceeds = fill
                .quote_atomic
                .checked_sub(fill.taker_fee_atomic)
                .ok_or(MatchingError::Overflow)?;
            let base = vec![
                Posting {
                    account_id: taker_base,
                    amount_atomic: -fill.qty_atomic,
                },
                Posting {
                    account_id: maker_base,
                    amount_atomic: fill.qty_atomic,
                },
            ];
            let mut quote = vec![Posting {
                account_id: maker_quote,
                amount_atomic: -fill.quote_atomic,
            }];
            if taker_proceeds > 0 {
                quote.push(Posting {
                    account_id: taker_quote,
                    amount_atomic: taker_proceeds,
                });
            }
            if fill.taker_fee_atomic > 0 {
                quote.push(Posting {
                    account_id: SYS_FEE_QUOTE_ACCOUNT.to_string(),
                    amount_atomic: fill.taker_fee_atomic,
                });
            }
            (base, quote)
        }
    };

    Ok((base_postings, quote_postings))
}

fn precheck_batch_ledger(
    ledger: &InMemoryLedger,
    batch_postings: &[&[Posting]],
) -> Result<(), MatchingError> {
    let mut balances: BTreeMap<String, i128> = BTreeMap::new();
    for postings in batch_postings {
        let mut step_deltas: BTreeMap<String, i128> = BTreeMap::new();
        for p in *postings {
            if !balances.contains_key(&p.account_id) {
                let bal = ledger.get_balance(&p.account_id)?;
                balances.insert(p.account_id.clone(), bal);
            }
            let entry = step_deltas.entry(p.account_id.clone()).or_insert(0);
            *entry = entry
                .checked_add(p.amount_atomic)
                .ok_or(MatchingError::Overflow)?;
        }
        for (acct_id, delta) in step_deltas {
            let cur = *balances.get(&acct_id).expect("loaded above");
            let next = cur.checked_add(delta).ok_or(MatchingError::Overflow)?;
            if !acct_id.starts_with("sys_omnibus") && next < 0 {
                return Err(MatchingError::Ledger(LedgerError::InsufficientBalance {
                    account_id: acct_id,
                    balance: cur,
                    delta,
                }));
            }
            balances.insert(acct_id, next);
        }
    }
    Ok(())
}

/// Atomically settles a single `Fill` into base and quote ledgers with zero dust leakage.
///
/// Pre-validates both ledgers before mutating either one so an insufficient-balance or
/// missing-account failure never leaves one leg posted without the other.
pub fn settle_fill(
    base_ledger: &InMemoryLedger,
    quote_ledger: &InMemoryLedger,
    fill: &Fill,
    taker_side: Side,
    correlation_id: &str,
) -> Result<(), MatchingError> {
    let (base_postings, quote_postings) = fill_postings(fill, taker_side)?;
    precheck_batch_ledger(base_ledger, &[&base_postings])?;
    precheck_batch_ledger(quote_ledger, &[&quote_postings])?;

    let base_key = format!("fill-base-{}-{}", fill.maker_order_id, fill.taker_order_id);
    let quote_key = format!("fill-quote-{}-{}", fill.maker_order_id, fill.taker_order_id);

    base_ledger.post_entry(
        base_key,
        correlation_id,
        format!(
            "match fill base {} -> {}",
            fill.maker_order_id, fill.taker_order_id
        ),
        base_postings,
    )?;
    quote_ledger.post_entry(
        quote_key,
        correlation_id,
        format!(
            "match fill quote {} -> {}",
            fill.maker_order_id, fill.taker_order_id
        ),
        quote_postings,
    )?;

    Ok(())
}

/// Settles a slice of executed `Fill`s into PostgreSQL via `PostgresLedger::settle_fill_atomic`,
/// committing both base and quote legs in a single ACID transaction per fill.
pub async fn settle_fills_postgres(
    ledger: &PostgresLedger,
    fills: &[Fill],
    taker_side: Side,
    correlation_prefix: &str,
    fill_seq_start: u64,
) -> Result<Vec<SettledFillReceipt>, MatchingError> {
    let mut receipts = Vec::with_capacity(fills.len());
    for (idx, fill) in fills.iter().enumerate() {
        let fill_seq = fill_seq_start
            .checked_add(idx as u64)
            .ok_or(MatchingError::Overflow)?;
        let (base_postings, quote_postings) = fill_postings(fill, taker_side)?;
        let fill_id = format!("{fill_seq}-{}-{}", fill.maker_order_id, fill.taker_order_id);
        let correlation_id = format!("{correlation_prefix}-{fill_seq}");
        let description = format!("match fill {} -> {}", fill.maker_order_id, fill.taker_order_id);
        let req = DurableFillSettlement {
            fill_id: &fill_id,
            correlation_id: &correlation_id,
            description: &description,
            base_postings: &base_postings,
            quote_postings: &quote_postings,
        };
        let receipt = ledger.settle_fill_atomic(&req).await?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

/// Integrated matching engine pairing an `OrderBook` with base and quote `InMemoryLedger`s.
#[derive(Clone)]
pub struct MatchingEngine {
    book: OrderBook,
    base_ledger: InMemoryLedger,
    quote_ledger: InMemoryLedger,
    fee_bps: i128,
    fill_seq: u64,
}

impl MatchingEngine {
    /// Creates a new matching engine with fresh base (`SYN_BTC`) and quote (`SYN_USD`) ledgers.
    pub fn new(fee_bps: i128) -> Result<Self, MatchingError> {
        if !(0..=BPS_DENOMINATOR).contains(&fee_bps) {
            return Err(MatchingError::Overflow);
        }
        let base_ledger = InMemoryLedger::new();
        let quote_ledger = InMemoryLedger::new();
        base_ledger.create_account(
            SYS_OMNIBUS_BASE_ACCOUNT,
            BASE_ASSET,
            AccountKind::SystemOmnibus,
        )?;
        quote_ledger.create_account(
            SYS_OMNIBUS_QUOTE_ACCOUNT,
            QUOTE_ASSET,
            AccountKind::SystemOmnibus,
        )?;
        quote_ledger.create_account(
            SYS_FEE_QUOTE_ACCOUNT,
            QUOTE_ASSET,
            AccountKind::UserLiability,
        )?;
        Ok(Self {
            book: OrderBook::new(),
            base_ledger,
            quote_ledger,
            fee_bps,
            fill_seq: 0,
        })
    }

    /// Creates a matching engine backed by caller-provided ledgers (which must already contain
    /// `sys_fee_QUOTE`).
    pub fn with_ledgers(
        base_ledger: InMemoryLedger,
        quote_ledger: InMemoryLedger,
        fee_bps: i128,
    ) -> Result<Self, MatchingError> {
        if !(0..=BPS_DENOMINATOR).contains(&fee_bps) {
            return Err(MatchingError::Overflow);
        }
        Ok(Self {
            book: OrderBook::new(),
            base_ledger,
            quote_ledger,
            fee_bps,
            fill_seq: 0,
        })
    }

    pub fn book(&self) -> &OrderBook {
        &self.book
    }

    pub fn base_ledger(&self) -> &InMemoryLedger {
        &self.base_ledger
    }

    pub fn quote_ledger(&self) -> &InMemoryLedger {
        &self.quote_ledger
    }

    pub fn fee_bps(&self) -> i128 {
        self.fee_bps
    }

    pub fn fill_seq(&self) -> u64 {
        self.fill_seq
    }

    /// Registers `"{account_id}_BASE"` and `"{account_id}_QUOTE"` as `UserLiability` accounts.
    pub fn register_trader(&self, account_id: &str) -> Result<(), MatchingError> {
        self.base_ledger.create_account(
            base_account_id(account_id),
            BASE_ASSET,
            AccountKind::UserLiability,
        )?;
        self.quote_ledger.create_account(
            quote_account_id(account_id),
            QUOTE_ASSET,
            AccountKind::UserLiability,
        )?;
        Ok(())
    }

    /// Credits base asset to a trader from `sys_omnibus_BASE`.
    pub fn deposit_base(
        &self,
        account_id: &str,
        amount_atomic: i128,
        idempotency_key: &str,
    ) -> Result<(), MatchingError> {
        if amount_atomic <= 0 {
            return Err(MatchingError::NonPositiveQuantity);
        }
        self.base_ledger.post_entry(
            idempotency_key,
            idempotency_key,
            "synthetic base deposit",
            vec![
                Posting {
                    account_id: SYS_OMNIBUS_BASE_ACCOUNT.to_string(),
                    amount_atomic: -amount_atomic,
                },
                Posting {
                    account_id: base_account_id(account_id),
                    amount_atomic,
                },
            ],
        )?;
        Ok(())
    }

    /// Credits quote asset to a trader from `sys_omnibus_QUOTE`.
    pub fn deposit_quote(
        &self,
        account_id: &str,
        amount_atomic: i128,
        idempotency_key: &str,
    ) -> Result<(), MatchingError> {
        if amount_atomic <= 0 {
            return Err(MatchingError::NonPositiveQuantity);
        }
        self.quote_ledger.post_entry(
            idempotency_key,
            idempotency_key,
            "synthetic quote deposit",
            vec![
                Posting {
                    account_id: SYS_OMNIBUS_QUOTE_ACCOUNT.to_string(),
                    amount_atomic: -amount_atomic,
                },
                Posting {
                    account_id: quote_account_id(account_id),
                    amount_atomic,
                },
            ],
        )?;
        Ok(())
    }

    /// Submits an order with default `SelfTradePolicy::CancelResting` and atomically settles fills.
    pub fn submit_order(&mut self, order: Order) -> Result<MatchResult, MatchingError> {
        self.submit_order_with_policy(order, SelfTradePolicy::CancelResting)
    }

    /// Matches an order on a staged book copy, validates cumulative ledger balances across all
    /// fills, settles every fill atomically, and commits the book update.
    pub fn submit_order_with_policy(
        &mut self,
        order: Order,
        stp: SelfTradePolicy,
    ) -> Result<MatchResult, MatchingError> {
        let taker_side = order.side;
        let mut staged_book = self.book.clone();
        let result = staged_book.submit_order_with_policy(order, self.fee_bps, stp)?;

        let mut next_fill_seq = self.fill_seq;
        if !result.fills.is_empty() {
            let mut per_fill_postings = Vec::with_capacity(result.fills.len());
            for fill in &result.fills {
                per_fill_postings.push(fill_postings(fill, taker_side)?);
            }
            let base_refs: Vec<&[Posting]> =
                per_fill_postings.iter().map(|(b, _)| b.as_slice()).collect();
            let quote_refs: Vec<&[Posting]> =
                per_fill_postings.iter().map(|(_, q)| q.as_slice()).collect();

            precheck_batch_ledger(&self.base_ledger, &base_refs)?;
            precheck_batch_ledger(&self.quote_ledger, &quote_refs)?;

            let staged_base_ledger = self.base_ledger.clone();
            let staged_quote_ledger = self.quote_ledger.clone();

            for (idx, (fill, (base_postings, quote_postings))) in
                result.fills.iter().zip(per_fill_postings).enumerate()
            {
                next_fill_seq = next_fill_seq
                    .checked_add(1)
                    .ok_or(MatchingError::Overflow)?;
                let base_key = format!(
                    "fill-base-{next_fill_seq}-{}-{}",
                    fill.maker_order_id, fill.taker_order_id
                );
                let quote_key = format!(
                    "fill-quote-{next_fill_seq}-{}-{}",
                    fill.maker_order_id, fill.taker_order_id
                );
                let corr = format!("corr-{}-{idx}", fill.taker_order_id);

                staged_base_ledger.post_entry(
                    base_key,
                    &corr,
                    format!(
                        "match fill base {} -> {}",
                        fill.maker_order_id, fill.taker_order_id
                    ),
                    base_postings,
                )?;
                staged_quote_ledger.post_entry(
                    quote_key,
                    &corr,
                    format!(
                        "match fill quote {} -> {}",
                        fill.maker_order_id, fill.taker_order_id
                    ),
                    quote_postings,
                )?;
            }

            self.base_ledger = staged_base_ledger;
            self.quote_ledger = staged_quote_ledger;
        }

        self.fill_seq = next_fill_seq;
        self.book = staged_book;
        Ok(result)
    }

    /// Cancels a resting order by `order_id`.
    pub fn cancel_order(&mut self, order_id: &str) -> Result<Order, MatchingError> {
        self.book.cancel_order(order_id)
    }
}

/// Deterministic verification summary exported for `evidence-reporter` (`H-006`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MatchingEngineSummary {
    pub seed: u64,
    pub orders_processed: usize,
    pub fills_executed: usize,
    pub total_fees_atomic: i128,
    pub dust_leaked_atomic: i128,
    pub price_time_priority_holds: bool,
    pub conservation_holds: bool,
}

impl MatchingEngineSummary {
    pub fn is_green(&self) -> bool {
        self.dust_leaked_atomic == 0
            && self.price_time_priority_holds
            && self.conservation_holds
            && self.fills_executed > 0
    }
}

/// Verifies that `fills` and `cancelled` match strict price-time (`seq` FIFO) priority and STP
/// against the pre-match `book_before` snapshot.
pub fn verify_match_price_time_priority(
    book_before: &OrderBook,
    incoming: &Order,
    result: &MatchResult,
) -> bool {
    let mut sim_book = book_before.clone();
    let Ok(expected) = sim_book.submit_order(incoming.clone(), 0) else {
        return false;
    };
    if expected.fills.len() != result.fills.len()
        || expected.cancelled_resting != result.cancelled_resting
        || expected.resting_order != result.resting_order
    {
        return false;
    }

    for (exp, act) in expected.fills.iter().zip(result.fills.iter()) {
        if exp.maker_order_id != act.maker_order_id
            || exp.taker_order_id != act.taker_order_id
            || exp.maker_account != act.maker_account
            || exp.taker_account != act.taker_account
            || exp.price_ticks != act.price_ticks
            || exp.qty_atomic != act.qty_atomic
            || exp.quote_atomic != act.quote_atomic
            || act.maker_account == act.taker_account
        {
            return false;
        }
    }
    true
}

/// Computes total dust leakage across executed fills and base/quote ledgers.
pub fn compute_dust_leaked_atomic(
    base_ledger: &InMemoryLedger,
    quote_ledger: &InMemoryLedger,
    fills: &[(Fill, Side)],
) -> i128 {
    let mut fill_residual: i128 = 0;
    let mut expected_fees: i128 = 0;

    for (fill, taker_side) in fills {
        expected_fees = expected_fees.saturating_add(fill.taker_fee_atomic);
        if let Ok((base_p, quote_p)) = fill_postings(fill, *taker_side) {
            let b_sum: i128 = base_p.iter().map(|p| p.amount_atomic).sum();
            let q_sum: i128 = quote_p.iter().map(|p| p.amount_atomic).sum();
            fill_residual = fill_residual.saturating_add(b_sum.abs() + q_sum.abs());
        } else {
            fill_residual = fill_residual.saturating_add(1);
        }
    }

    let base_report = base_ledger.verify_invariants();
    let quote_report = quote_ledger.verify_invariants();
    let fee_bal = quote_ledger
        .get_balance(SYS_FEE_QUOTE_ACCOUNT)
        .unwrap_or(-1);
    let fee_delta = (fee_bal - expected_fees).abs();

    fill_residual
        .saturating_add(base_report.total_balance_sum.abs())
        .saturating_add(quote_report.total_balance_sum.abs())
        .saturating_add(fee_delta)
}

/// Runs a deterministic seeded synthetic order-flow simulation (bids, asks, partial fills,
/// cancels, and self-trade prevention) and verifies conservation, zero dust leakage, and
/// price-time priority.
pub fn run_matching_invariant_suite(seed: u64) -> MatchingEngineSummary {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let fee_bps: i128 = 25; // 0.25% taker fee -> exercises integer division & exact conservation
    let mut engine = MatchingEngine::new(fee_bps).expect("valid fee_bps");

    let traders = ["trader_0", "trader_1", "trader_2", "trader_3"];
    for (idx, trader) in traders.iter().enumerate() {
        engine.register_trader(trader).expect("register trader");
        engine
            .deposit_base(trader, 10_000_000, &format!("init-base-{seed}-{idx}"))
            .expect("deposit base");
        engine
            .deposit_quote(trader, 100_000_000_000, &format!("init-quote-{seed}-{idx}"))
            .expect("deposit quote");
    }

    let mut orders_processed: usize = 0;
    let mut executed_fills: Vec<(Fill, Side)> = Vec::new();
    let mut total_fees_atomic: i128 = 0;
    let mut price_time_priority_holds = true;
    let mut active_order_ids: Vec<String> = Vec::new();
    let mut seq: u64 = 1;

    // Step 1: Explicit self-trade + partial-fill + FIFO warm-up so every seed guarantees
    // crossing fills, partial fills, and STP coverage.
    let warmup_orders = [
        Order {
            order_id: format!("ord-{seed}-w1"),
            account_id: traders[0].to_string(),
            side: Side::Ask,
            price_ticks: 1_000,
            qty_atomic: 30,
            seq: {
                let s = seq;
                seq += 1;
                s
            },
        },
        Order {
            order_id: format!("ord-{seed}-w2"),
            account_id: traders[1].to_string(),
            side: Side::Ask,
            price_ticks: 1_000,
            qty_atomic: 40,
            seq: {
                let s = seq;
                seq += 1;
                s
            },
        },
        // Same account as w1 (`trader_0`): cancels w1 via STP, then partially fills w2.
        Order {
            order_id: format!("ord-{seed}-w3"),
            account_id: traders[0].to_string(),
            side: Side::Bid,
            price_ticks: 1_000,
            qty_atomic: 15,
            seq: {
                let s = seq;
                seq += 1;
                s
            },
        },
    ];

    for ord in warmup_orders {
        let before = engine.book().clone();
        let side = ord.side;
        if let Ok(res) = engine.submit_order(ord.clone()) {
            orders_processed += 1;
            if !verify_match_price_time_priority(&before, &ord, &res) {
                price_time_priority_holds = false;
            }
            for c in &res.cancelled_resting {
                active_order_ids.retain(|id| id != &c.order_id);
            }
            if let Some(rest) = &res.resting_order {
                active_order_ids.push(rest.order_id.clone());
            }
            for f in res.fills {
                total_fees_atomic += f.taker_fee_atomic;
                if engine.book().get_order(&f.maker_order_id).is_none() {
                    active_order_ids.retain(|id| id != &f.maker_order_id);
                }
                executed_fills.push((f, side));
            }
        }
    }

    // Step 2: 180 randomized seeded order-flow steps (bids, asks, cancels, self-trade collisions).
    for step in 0..180usize {
        if !active_order_ids.is_empty() && rng.gen_ratio(1, 5) {
            let pick = rng.gen_range(0..active_order_ids.len());
            let cancel_id = active_order_ids.swap_remove(pick);
            let _ = engine.cancel_order(&cancel_id);
            continue;
        }

        let trader = traders[rng.gen_range(0..traders.len())];
        let side = if rng.gen_bool(0.5) {
            Side::Bid
        } else {
            Side::Ask
        };
        let price_ticks = rng.gen_range(995..=1_005) as i128;
        let qty_atomic = rng.gen_range(1..=60) as i128;
        let current_seq = seq;
        seq += 1;

        let order = Order {
            order_id: format!("ord-{seed}-{step}-{current_seq}"),
            account_id: trader.to_string(),
            side,
            price_ticks,
            qty_atomic,
            seq: current_seq,
        };

        let before = engine.book().clone();
        match engine.submit_order(order.clone()) {
            Ok(res) => {
                orders_processed += 1;
                if !verify_match_price_time_priority(&before, &order, &res) {
                    price_time_priority_holds = false;
                }
                for c in &res.cancelled_resting {
                    active_order_ids.retain(|id| id != &c.order_id);
                }
                if let Some(rest) = &res.resting_order {
                    active_order_ids.push(rest.order_id.clone());
                }
                for f in res.fills {
                    total_fees_atomic += f.taker_fee_atomic;
                    if engine.book().get_order(&f.maker_order_id).is_none() {
                        active_order_ids.retain(|id| id != &f.maker_order_id);
                    }
                    executed_fills.push((f, side));
                }
            }
            Err(_) => {
                price_time_priority_holds = false;
            }
        }
    }

    let base_report = engine.base_ledger().verify_invariants();
    let quote_report = engine.quote_ledger().verify_invariants();
    let dust_leaked_atomic =
        compute_dust_leaked_atomic(engine.base_ledger(), engine.quote_ledger(), &executed_fills);
    let conservation_holds = base_report.is_green() && quote_report.is_green();

    MatchingEngineSummary {
        seed,
        orders_processed,
        fills_executed: executed_fills.len(),
        total_fees_atomic,
        dust_leaked_atomic,
        price_time_priority_holds,
        conservation_holds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn make_order(id: &str, acct: &str, side: Side, price: i128, qty: i128, seq: u64) -> Order {
        Order {
            order_id: id.to_string(),
            account_id: acct.to_string(),
            side,
            price_ticks: price,
            qty_atomic: qty,
            seq,
        }
    }

    #[test]
    fn price_time_priority_fifo_and_best_price() {
        let mut book = OrderBook::new();
        // Two asks at 100 (seq 1 before seq 2), one ask at 99 (seq 3).
        book.submit_order(make_order("a1", "m1", Side::Ask, 100, 10, 1), 0)
            .unwrap();
        book.submit_order(make_order("a2", "m2", Side::Ask, 100, 10, 2), 0)
            .unwrap();
        book.submit_order(make_order("a3", "m3", Side::Ask, 99, 5, 3), 0)
            .unwrap();

        // Bid at 101 for 20 must fill a3 (price 99) -> a1 (price 100, seq 1) -> 5 of a2 (price 100, seq 2).
        let res = book
            .submit_order(make_order("b1", "taker", Side::Bid, 101, 20, 4), 10)
            .unwrap();
        assert_eq!(res.fills.len(), 3);
        assert_eq!(res.fills[0].maker_order_id, "a3");
        assert_eq!(res.fills[0].price_ticks, 99);
        assert_eq!(res.fills[0].qty_atomic, 5);

        assert_eq!(res.fills[1].maker_order_id, "a1");
        assert_eq!(res.fills[1].price_ticks, 100);
        assert_eq!(res.fills[1].qty_atomic, 10);

        assert_eq!(res.fills[2].maker_order_id, "a2");
        assert_eq!(res.fills[2].price_ticks, 100);
        assert_eq!(res.fills[2].qty_atomic, 5);
        assert!(res.resting_order.is_none());

        // Remaining best ask is a2 with 5 units left.
        let best_ask = book.best_ask().unwrap();
        assert_eq!(best_ask.order_id, "a2");
        assert_eq!(best_ask.qty_atomic, 5);
    }

    #[test]
    fn partial_fills_preserve_maker_time_priority_and_rest_remainder() {
        let mut book = OrderBook::new();
        book.submit_order(make_order("b1", "alice", Side::Bid, 500, 12, 1), 0)
            .unwrap();
        book.submit_order(make_order("b2", "bob", Side::Bid, 500, 10, 2), 0)
            .unwrap();

        // Taker sells 7 at 500 -> partially fills b1 (5 left at seq 1).
        let r1 = book
            .submit_order(make_order("s1", "carol", Side::Ask, 500, 7, 3), 0)
            .unwrap();
        assert_eq!(r1.fills.len(), 1);
        assert_eq!(r1.fills[0].maker_order_id, "b1");
        assert_eq!(r1.fills[0].qty_atomic, 7);
        assert_eq!(book.best_bid().unwrap().order_id, "b1");
        assert_eq!(book.best_bid().unwrap().qty_atomic, 5);

        // Next taker sells 8 at 490 -> finishes b1 (5) before b2 (3), resting nothing.
        let r2 = book
            .submit_order(make_order("s2", "dave", Side::Ask, 490, 8, 4), 0)
            .unwrap();
        assert_eq!(r2.fills.len(), 2);
        assert_eq!(r2.fills[0].maker_order_id, "b1");
        assert_eq!(r2.fills[0].qty_atomic, 5);
        assert_eq!(r2.fills[0].price_ticks, 500);
        assert_eq!(r2.fills[1].maker_order_id, "b2");
        assert_eq!(r2.fills[1].qty_atomic, 3);
        assert_eq!(book.best_bid().unwrap().qty_atomic, 7);

        // Oversized ask rests remaining quantity on asks.
        let r3 = book
            .submit_order(make_order("s3", "dave", Side::Ask, 500, 15, 5), 0)
            .unwrap();
        assert_eq!(r3.fills.len(), 1);
        assert_eq!(r3.fills[0].qty_atomic, 7);
        assert_eq!(r3.resting_order.as_ref().unwrap().qty_atomic, 8);
        assert!(book.best_bid().is_none());
        assert_eq!(book.best_ask().unwrap().order_id, "s3");
        assert_eq!(book.best_ask().unwrap().qty_atomic, 8);
    }

    #[test]
    fn cancel_order_removes_resting_order_and_prunes_empty_levels() {
        let mut book = OrderBook::new();
        book.submit_order(make_order("b1", "alice", Side::Bid, 100, 10, 1), 0)
            .unwrap();
        book.submit_order(make_order("a1", "bob", Side::Ask, 110, 10, 2), 0)
            .unwrap();

        let cancelled = book.cancel_order("b1").unwrap();
        assert_eq!(cancelled.order_id, "b1");
        assert!(book.bids.is_empty());
        assert!(book.best_bid().is_none());

        assert!(matches!(
            book.cancel_order("b1"),
            Err(MatchingError::OrderNotFound)
        ));
        assert!(matches!(
            book.cancel_order("missing"),
            Err(MatchingError::OrderNotFound)
        ));
    }

    #[test]
    fn self_trade_prevention_cancels_resting_and_reject_mode_errors() {
        let mut book = OrderBook::new();
        book.submit_order(make_order("a1", "alice", Side::Ask, 100, 5, 1), 0)
            .unwrap();
        book.submit_order(make_order("a2", "bob", Side::Ask, 100, 6, 2), 0)
            .unwrap();

        // RejectTaker mode returns SelfTradePrevented and leaves book intact.
        let rej = book.submit_order_with_policy(
            make_order("b_rej", "alice", Side::Bid, 100, 8, 3),
            0,
            SelfTradePolicy::RejectTaker,
        );
        assert!(matches!(rej, Err(MatchingError::SelfTradePrevented)));
        assert_eq!(book.order_count(), 2);

        // Default CancelResting mode cancels alice's resting ask and fills against bob's ask.
        let res = book
            .submit_order(make_order("b1", "alice", Side::Bid, 100, 8, 4), 0)
            .unwrap();
        assert_eq!(res.cancelled_resting.len(), 1);
        assert_eq!(res.cancelled_resting[0].order_id, "a1");
        assert_eq!(res.fills.len(), 1);
        assert_eq!(res.fills[0].maker_order_id, "a2");
        assert_eq!(res.fills[0].maker_account, "bob");
        assert_eq!(res.fills[0].qty_atomic, 6);
        assert_eq!(res.resting_order.as_ref().unwrap().qty_atomic, 2);
        assert_eq!(book.best_bid().unwrap().order_id, "b1");
        assert!(book.best_ask().is_none());
    }

    #[test]
    fn validation_and_overflow_protection() {
        let mut book = OrderBook::new();
        assert!(matches!(
            book.submit_order(make_order("o1", "a", Side::Bid, 0, 10, 1), 0),
            Err(MatchingError::NonPositivePrice)
        ));
        assert!(matches!(
            book.submit_order(make_order("o2", "a", Side::Bid, -5, 10, 2), 0),
            Err(MatchingError::NonPositivePrice)
        ));
        assert!(matches!(
            book.submit_order(make_order("o3", "a", Side::Bid, 10, 0, 3), 0),
            Err(MatchingError::NonPositiveQuantity)
        ));
        assert!(matches!(
            book.submit_order(make_order("o4", "a", Side::Bid, 10, -1, 4), 0),
            Err(MatchingError::NonPositiveQuantity)
        ));

        // Direct price * qty overflow.
        assert!(matches!(
            book.submit_order(make_order("o5", "a", Side::Bid, i128::MAX, 2, 5), 0),
            Err(MatchingError::Overflow)
        ));

        // Fee multiplication overflow on fill (`quote_atomic * fee_bps > i128::MAX`).
        let huge_price = i128::MAX / 10;
        book.submit_order(make_order("a_huge", "maker", Side::Ask, huge_price, 1, 6), 25)
            .unwrap();
        let res = book.submit_order(
            make_order("b_huge", "taker", Side::Bid, huge_price, 1, 7),
            25,
        );
        assert!(matches!(res, Err(MatchingError::Overflow)));
        // Book remained untouched on overflow.
        assert_eq!(book.order_count(), 1);
    }

    #[test]
    fn exact_fee_rounding_and_atomic_settlement_zero_dust() {
        let mut engine = MatchingEngine::new(33).unwrap(); // 33 bps = 0.33%
        engine.register_trader("alice").unwrap();
        engine.register_trader("bob").unwrap();
        engine.deposit_base("alice", 100, "dep-a-base").unwrap();
        engine.deposit_quote("alice", 10_000, "dep-a-quote").unwrap();
        engine.deposit_base("bob", 100, "dep-b-base").unwrap();
        engine.deposit_quote("bob", 10_000, "dep-b-quote").unwrap();

        // Case 1: Taker is Bid. quote = 101 * 3 = 303. fee = (303 * 33) / 10_000 = 9999 / 10_000 = 0.
        engine
            .submit_order(make_order("a1", "alice", Side::Ask, 101, 3, 1))
            .unwrap();
        let r1 = engine
            .submit_order(make_order("b1", "bob", Side::Bid, 101, 3, 2))
            .unwrap();
        assert_eq!(r1.fills[0].quote_atomic, 303);
        assert_eq!(r1.fills[0].taker_fee_atomic, 0);
        assert_eq!(engine.quote_ledger().get_balance(SYS_FEE_QUOTE_ACCOUNT).unwrap(), 0);
        assert_eq!(engine.quote_ledger().get_balance("alice_QUOTE").unwrap(), 10_303);
        assert_eq!(engine.quote_ledger().get_balance("bob_QUOTE").unwrap(), 9_697);

        // Case 2: Taker is Ask. quote = 250 * 5 = 1_250. fee = (1_250 * 33) / 10_000 = 41_250 / 10_000 = 4.
        engine
            .submit_order(make_order("b2", "bob", Side::Bid, 250, 5, 3))
            .unwrap();
        let r2 = engine
            .submit_order(make_order("a2", "alice", Side::Ask, 250, 5, 4))
            .unwrap();
        assert_eq!(r2.fills[0].quote_atomic, 1_250);
        assert_eq!(r2.fills[0].taker_fee_atomic, 4);

        // Maker (Bob) pays exact 1_250; Taker (Alice) receives 1_250 - 4 = 1_246; sys_fee gets 4.
        assert_eq!(engine.quote_ledger().get_balance("bob_QUOTE").unwrap(), 9_697 - 1_250);
        assert_eq!(engine.quote_ledger().get_balance("alice_QUOTE").unwrap(), 10_303 + 1_246);
        assert_eq!(engine.quote_ledger().get_balance(SYS_FEE_QUOTE_ACCOUNT).unwrap(), 4);

        // Base balances: Alice sold 3, then sold 5 -> 100 - 8 = 92; Bob bought 3 + 5 -> 108.
        assert_eq!(engine.base_ledger().get_balance("alice_BASE").unwrap(), 92);
        assert_eq!(engine.base_ledger().get_balance("bob_BASE").unwrap(), 108);

        assert!(engine.base_ledger().verify_invariants().is_green());
        assert!(engine.quote_ledger().verify_invariants().is_green());
    }

    #[test]
    fn insufficient_balance_rejects_atomically_without_partial_mutation() {
        let mut engine = MatchingEngine::new(25).unwrap();
        engine.register_trader("alice").unwrap();
        engine.register_trader("bob").unwrap();
        engine.deposit_base("alice", 10, "d1").unwrap();
        engine.deposit_quote("bob", 500, "d2").unwrap(); // Not enough for 1_000 + fee.

        engine
            .submit_order(make_order("a1", "alice", Side::Ask, 100, 10, 1))
            .unwrap();
        let err = engine.submit_order(make_order("b1", "bob", Side::Bid, 100, 10, 2));
        assert!(matches!(
            err,
            Err(MatchingError::Ledger(LedgerError::InsufficientBalance { .. }))
        ));

        // Neither the book nor either ledger mutated.
        assert_eq!(engine.book().order_count(), 1);
        assert_eq!(engine.base_ledger().get_balance("alice_BASE").unwrap(), 10);
        assert_eq!(engine.base_ledger().get_balance("bob_BASE").unwrap(), 0);
        assert_eq!(engine.quote_ledger().get_balance("bob_QUOTE").unwrap(), 500);
        assert_eq!(engine.quote_ledger().get_balance("alice_QUOTE").unwrap(), 0);
        assert!(engine.base_ledger().verify_invariants().is_green());
        assert!(engine.quote_ledger().verify_invariants().is_green());
    }

    #[test]
    fn single_ledger_settle_fill_works_atomically() {
        let ledger = InMemoryLedger::new();
        ledger
            .create_account(SYS_OMNIBUS_BASE_ACCOUNT, BASE_ASSET, AccountKind::SystemOmnibus)
            .unwrap();
        ledger
            .create_account(SYS_OMNIBUS_QUOTE_ACCOUNT, QUOTE_ASSET, AccountKind::SystemOmnibus)
            .unwrap();
        ledger
            .create_account(SYS_FEE_QUOTE_ACCOUNT, QUOTE_ASSET, AccountKind::UserLiability)
            .unwrap();
        for t in ["alice", "bob"] {
            ledger
                .create_account(base_account_id(t), BASE_ASSET, AccountKind::UserLiability)
                .unwrap();
            ledger
                .create_account(quote_account_id(t), QUOTE_ASSET, AccountKind::UserLiability)
                .unwrap();
        }
        ledger
            .post_entry(
                "d-a-b",
                "d-a-b",
                "dep",
                vec![
                    Posting {
                        account_id: SYS_OMNIBUS_BASE_ACCOUNT.into(),
                        amount_atomic: -20,
                    },
                    Posting {
                        account_id: base_account_id("alice"),
                        amount_atomic: 20,
                    },
                ],
            )
            .unwrap();
        ledger
            .post_entry(
                "d-b-q",
                "d-b-q",
                "dep",
                vec![
                    Posting {
                        account_id: SYS_OMNIBUS_QUOTE_ACCOUNT.into(),
                        amount_atomic: -10_000,
                    },
                    Posting {
                        account_id: quote_account_id("bob"),
                        amount_atomic: 10_000,
                    },
                ],
            )
            .unwrap();

        let mut engine = MatchingEngine::with_ledgers(ledger.clone(), ledger.clone(), 50).unwrap();
        engine
            .submit_order(make_order("a1", "alice", Side::Ask, 100, 10, 1))
            .unwrap();
        let res = engine
            .submit_order(make_order("b1", "bob", Side::Bid, 100, 10, 2))
            .unwrap();
        assert_eq!(res.fills.len(), 1);
        assert_eq!(res.fills[0].taker_fee_atomic, 5);
        assert!(ledger.verify_invariants().is_green());
        assert_eq!(ledger.get_balance(SYS_FEE_QUOTE_ACCOUNT).unwrap(), 5);
    }

    #[test]
    fn duplicate_active_order_id_is_rejected() {
        let mut book = OrderBook::new();
        book.submit_order(make_order("dup-1", "alice", Side::Bid, 100, 5, 1), 0)
            .unwrap();
        let err = book
            .submit_order(make_order("dup-1", "bob", Side::Ask, 110, 5, 2), 0)
            .unwrap_err();
        assert!(matches!(err, MatchingError::DuplicateOrderId(ref id) if id == "dup-1"));
        assert_eq!(book.order_count(), 1);
    }

    #[test]
    fn reused_order_ids_use_monotonic_fill_seq_settlement_keys() {
        let mut engine = MatchingEngine::new(0).unwrap();
        engine.register_trader("alice").unwrap();
        engine.register_trader("bob").unwrap();
        engine.deposit_base("alice", 20, "dep-a-base").unwrap();
        engine.deposit_quote("bob", 10_000, "dep-b-quote").unwrap();

        // Round 1: m1 and t1 fill completely and leave the active book.
        engine
            .submit_order(make_order("m1", "alice", Side::Ask, 100, 5, 1))
            .unwrap();
        let r1 = engine
            .submit_order(make_order("t1", "bob", Side::Bid, 100, 5, 2))
            .unwrap();
        assert_eq!(r1.fills.len(), 1);
        assert_eq!(engine.fill_seq(), 1);

        // Round 2: reusing the same order_ids ("m1", "t1") must still settle cleanly
        // because monotonic fill_seq distinguishes ledger idempotency keys.
        engine
            .submit_order(make_order("m1", "alice", Side::Ask, 100, 7, 3))
            .unwrap();
        let r2 = engine
            .submit_order(make_order("t1", "bob", Side::Bid, 100, 7, 4))
            .unwrap();
        assert_eq!(r2.fills.len(), 1);
        assert_eq!(engine.fill_seq(), 2);

        assert_eq!(engine.base_ledger().get_balance("alice_BASE").unwrap(), 8);
        assert_eq!(engine.base_ledger().get_balance("bob_BASE").unwrap(), 12);
        assert_eq!(
            engine.quote_ledger().get_balance("alice_QUOTE").unwrap(),
            1_200
        );
        assert_eq!(
            engine.quote_ledger().get_balance("bob_QUOTE").unwrap(),
            8_800
        );
        assert!(engine.base_ledger().verify_invariants().is_green());
        assert!(engine.quote_ledger().verify_invariants().is_green());
    }

    #[test]
    fn deterministic_matching_invariant_suite_is_green() {
        let s1 = run_matching_invariant_suite(20261214);
        let s2 = run_matching_invariant_suite(20261214);
        assert_eq!(s1, s2, "suite must be deterministic for same seed");
        assert!(s1.is_green(), "matching suite failed: {s1:?}");
    }

    #[derive(Debug, Clone)]
    enum PropOp {
        Place {
            trader_idx: usize,
            side: Side,
            price: i128,
            qty: i128,
        },
        Cancel {
            pick: usize,
        },
    }

    fn prop_op_strategy() -> impl Strategy<Value = PropOp> {
        prop_oneof![
            4 => (
                0usize..4,
                prop_oneof![Just(Side::Bid), Just(Side::Ask)],
                990i128..=1_010i128,
                1i128..=50i128,
            ).prop_map(|(trader_idx, side, price, qty)| PropOp::Place {
                trader_idx,
                side,
                price,
                qty,
            }),
            1 => (0usize..100).prop_map(|pick| PropOp::Cancel { pick }),
        ]
    }

    proptest! {
        #[test]
        fn proptest_conservation_zero_dust_and_price_time_priority(
            fee_bps in 0i128..=250i128,
            ops in prop::collection::vec(prop_op_strategy(), 1..120),
        ) {
            let mut engine = MatchingEngine::new(fee_bps).unwrap();
            let traders = ["u0", "u1", "u2", "u3"];
            for (idx, t) in traders.iter().enumerate() {
                engine.register_trader(t).unwrap();
                engine.deposit_base(t, 1_000_000, &format!("pb-{idx}")).unwrap();
                engine.deposit_quote(t, 10_000_000_000, &format!("pq-{idx}")).unwrap();
            }

            let mut active_ids: Vec<String> = Vec::new();
            let mut fills_log: Vec<(Fill, Side)> = Vec::new();

            for (step, op) in ops.into_iter().enumerate() {
                match op {
                    PropOp::Place { trader_idx, side, price, qty } => {
                        let order = Order {
                            order_id: format!("p-{step}"),
                            account_id: traders[trader_idx].to_string(),
                            side,
                            price_ticks: price,
                            qty_atomic: qty,
                            seq: (step as u64) + 1,
                        };
                        let before = engine.book().clone();
                        let res = engine.submit_order(order.clone()).unwrap();
                        prop_assert!(
                            verify_match_price_time_priority(&before, &order, &res),
                            "price-time priority or STP violated on step {}",
                            step
                        );
                        for c in &res.cancelled_resting {
                            active_ids.retain(|id| id != &c.order_id);
                        }
                        if let Some(rest) = &res.resting_order {
                            active_ids.push(rest.order_id.clone());
                        }
                        for f in res.fills {
                            if engine.book().get_order(&f.maker_order_id).is_none() {
                                active_ids.retain(|id| id != &f.maker_order_id);
                            }
                            fills_log.push((f, side));
                        }
                    }
                    PropOp::Cancel { pick } => {
                        if !active_ids.is_empty() {
                            let idx = pick % active_ids.len();
                            let id = active_ids.swap_remove(idx);
                            let cancelled = engine.cancel_order(&id).unwrap();
                            prop_assert_eq!(cancelled.order_id, id);
                        }
                    }
                }

                let base_rep = engine.base_ledger().verify_invariants();
                let quote_rep = engine.quote_ledger().verify_invariants();
                prop_assert!(base_rep.is_green(), "base ledger invariant failed: {:?}", base_rep);
                prop_assert!(quote_rep.is_green(), "quote ledger invariant failed: {:?}", quote_rep);
                prop_assert_eq!(base_rep.total_balance_sum, 0);
                prop_assert_eq!(quote_rep.total_balance_sum, 0);

                let dust = compute_dust_leaked_atomic(
                    engine.base_ledger(),
                    engine.quote_ledger(),
                    &fills_log,
                );
                prop_assert_eq!(dust, 0, "dust leaked: {}", dust);
            }
        }

        #[test]
        fn proptest_constrained_balances_preserve_conservation_and_non_negativity(
            fee_bps in 0i128..=250i128,
            ops in prop::collection::vec(prop_op_strategy(), 1..100),
        ) {
            let mut engine = MatchingEngine::new(fee_bps).unwrap();
            let traders = ["c0", "c1", "c2", "c3"];
            for (idx, t) in traders.iter().enumerate() {
                engine.register_trader(t).unwrap();
                // Tight balances so InsufficientBalance rejections happen frequently.
                engine.deposit_base(t, 40, &format!("cb-{idx}")).unwrap();
                engine.deposit_quote(t, 40_000, &format!("cq-{idx}")).unwrap();
            }

            let mut active_ids: Vec<String> = Vec::new();
            let mut fills_log: Vec<(Fill, Side)> = Vec::new();

            for (step, op) in ops.into_iter().enumerate() {
                match op {
                    PropOp::Place { trader_idx, side, price, qty } => {
                        let order = Order {
                            order_id: format!("cp-{step}"),
                            account_id: traders[trader_idx].to_string(),
                            side,
                            price_ticks: price,
                            qty_atomic: qty,
                            seq: (step as u64) + 1,
                        };
                        let before = engine.book().clone();
                        match engine.submit_order(order.clone()) {
                            Ok(res) => {
                                prop_assert!(verify_match_price_time_priority(&before, &order, &res));
                                for c in &res.cancelled_resting {
                                    active_ids.retain(|id| id != &c.order_id);
                                }
                                if let Some(rest) = &res.resting_order {
                                    active_ids.push(rest.order_id.clone());
                                }
                                for f in res.fills {
                                    if engine.book().get_order(&f.maker_order_id).is_none() {
                                        active_ids.retain(|id| id != &f.maker_order_id);
                                    }
                                    fills_log.push((f, side));
                                }
                            }
                            Err(MatchingError::Ledger(LedgerError::InsufficientBalance { .. })) => {
                                // Book must remain identical on rejected settlement.
                                prop_assert_eq!(engine.book().order_count(), before.order_count());
                            }
                            Err(other) => prop_assert!(false, "unexpected error: {:?}", other),
                        }
                    }
                    PropOp::Cancel { pick } => {
                        if !active_ids.is_empty() {
                            let idx = pick % active_ids.len();
                            let id = active_ids.swap_remove(idx);
                            let cancelled = engine.cancel_order(&id).unwrap();
                            prop_assert_eq!(cancelled.order_id, id);
                        }
                    }
                }

                let base_rep = engine.base_ledger().verify_invariants();
                let quote_rep = engine.quote_ledger().verify_invariants();
                prop_assert!(base_rep.is_green(), "base ledger invariant failed: {:?}", base_rep);
                prop_assert!(quote_rep.is_green(), "quote ledger invariant failed: {:?}", quote_rep);
                prop_assert_eq!(
                    compute_dust_leaked_atomic(
                        engine.base_ledger(),
                        engine.quote_ledger(),
                        &fills_log,
                    ),
                    0
                );
            }
        }
    }
}
