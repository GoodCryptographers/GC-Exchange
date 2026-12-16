use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::process;

use ledger::LedgerError;
use matching_engine::{
    base_account_id, compute_dust_leaked_atomic, quote_account_id, Fill, MatchingEngine,
    MatchingError, Order, Side, SYS_FEE_QUOTE_ACCOUNT,
};

fn error_tag(err: &MatchingError) -> &'static str {
    match err {
        MatchingError::NonPositivePrice => "INVALID_PRICE",
        MatchingError::NonPositiveQuantity => "INVALID_QTY",
        MatchingError::Overflow => "OVERFLOW",
        MatchingError::SelfTradePrevented => "SELF_TRADE",
        MatchingError::OrderNotFound => "ORDER_NOT_FOUND",
        MatchingError::DuplicateOrderId(_) => "DUPLICATE_ORDER",
        MatchingError::Ledger(LedgerError::InsufficientBalance { .. }) => "INSUFFICIENT_BALANCE",
        MatchingError::Ledger(LedgerError::AccountNotFound(_)) => "ACCOUNT_NOT_FOUND",
        MatchingError::Ledger(LedgerError::AccountExists(_)) => "DUPLICATE_ACCOUNT",
        MatchingError::Ledger(LedgerError::Overflow) => "OVERFLOW",
        MatchingError::Ledger(_) => "LEDGER_ERROR",
    }
}

fn run(corpus_path: &str) -> Result<(), String> {
    let contents = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed to read corpus '{corpus_path}': {e}"))?;

    let mut engine: Option<MatchingEngine> = None;
    let mut accounts: BTreeSet<String> = BTreeSet::new();
    let mut executed_fills: Vec<(Fill, Side)> = Vec::new();

    for (idx, raw_line) in contents.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        match tokens.as_slice() {
            ["FEE_BPS", bps_str] => {
                if engine.is_some() {
                    return Err(format!("line {line_num}: duplicate FEE_BPS command"));
                }
                let fee_bps: i128 = bps_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid FEE_BPS '{bps_str}': {e}"))?;
                let eng = MatchingEngine::new(fee_bps)
                    .map_err(|e| format!("line {line_num}: FEE_BPS failed: {e}"))?;
                engine = Some(eng);
            }
            ["REGISTER", account_id] => {
                let eng = engine
                    .as_mut()
                    .ok_or_else(|| format!("line {line_num}: FEE_BPS must precede REGISTER"))?;
                eng.register_trader(account_id)
                    .map_err(|e| format!("line {line_num}: REGISTER failed: {e}"))?;
                accounts.insert((*account_id).to_string());
            }
            ["DEPOSIT_BASE", account_id, amt_str] => {
                let eng = engine
                    .as_mut()
                    .ok_or_else(|| format!("line {line_num}: FEE_BPS must precede DEPOSIT_BASE"))?;
                let amount: i128 = amt_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid amount '{amt_str}': {e}"))?;
                let key = format!("dep-base-{line_num}");
                eng.deposit_base(account_id, amount, &key)
                    .map_err(|e| format!("line {line_num}: DEPOSIT_BASE failed: {e}"))?;
            }
            ["DEPOSIT_QUOTE", account_id, amt_str] => {
                let eng = engine
                    .as_mut()
                    .ok_or_else(|| format!("line {line_num}: FEE_BPS must precede DEPOSIT_QUOTE"))?;
                let amount: i128 = amt_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid amount '{amt_str}': {e}"))?;
                let key = format!("dep-quote-{line_num}");
                eng.deposit_quote(account_id, amount, &key)
                    .map_err(|e| format!("line {line_num}: DEPOSIT_QUOTE failed: {e}"))?;
            }
            ["ORDER", order_id, account_id, side_str, price_str, qty_str, seq_str] => {
                let eng = engine
                    .as_mut()
                    .ok_or_else(|| format!("line {line_num}: FEE_BPS must precede ORDER"))?;
                let side = match *side_str {
                    "BID" => Side::Bid,
                    "ASK" => Side::Ask,
                    other => {
                        return Err(format!("line {line_num}: invalid side '{other}'"));
                    }
                };
                let price_ticks: i128 = price_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid price '{price_str}': {e}"))?;
                let qty_atomic: i128 = qty_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid qty '{qty_str}': {e}"))?;
                let seq: u64 = seq_str
                    .parse()
                    .map_err(|e| format!("line {line_num}: invalid seq '{seq_str}': {e}"))?;

                let order = Order {
                    order_id: (*order_id).to_string(),
                    account_id: (*account_id).to_string(),
                    side,
                    price_ticks,
                    qty_atomic,
                    seq,
                };

                match eng.submit_order(order) {
                    Ok(res) => {
                        let resting_str = match &res.resting_order {
                            Some(r) => r.qty_atomic.to_string(),
                            None => "NONE".to_string(),
                        };
                        println!(
                            "ORDER {order_id} OK fills={} cancelled={} resting={resting_str}",
                            res.fills.len(),
                            res.cancelled_resting.len()
                        );
                        for fill in res.fills {
                            println!(
                                "FILL maker={} taker={} maker_acct={} taker_acct={} price={} qty={} quote={} fee={}",
                                fill.maker_order_id,
                                fill.taker_order_id,
                                fill.maker_account,
                                fill.taker_account,
                                fill.price_ticks,
                                fill.qty_atomic,
                                fill.quote_atomic,
                                fill.taker_fee_atomic
                            );
                            executed_fills.push((fill, side));
                        }
                        for cancelled in res.cancelled_resting {
                            println!("STP_CANCEL {}", cancelled.order_id);
                        }
                    }
                    Err(err) => {
                        println!("ORDER {order_id} ERR {}", error_tag(&err));
                    }
                }
            }
            ["CANCEL", order_id] => {
                let eng = engine
                    .as_mut()
                    .ok_or_else(|| format!("line {line_num}: FEE_BPS must precede CANCEL"))?;
                match eng.cancel_order(order_id) {
                    Ok(ord) => {
                        println!("CANCEL {order_id} OK qty={}", ord.qty_atomic);
                    }
                    Err(err) => {
                        println!("CANCEL {order_id} ERR {}", error_tag(&err));
                    }
                }
            }
            _ => {
                return Err(format!("line {line_num}: unrecognized command '{line}'"));
            }
        }
    }

    let eng = engine.ok_or_else(|| "corpus did not contain FEE_BPS".to_string())?;
    for acct in &accounts {
        let base_bal = eng
            .base_ledger()
            .get_balance(&base_account_id(acct))
            .map_err(|e| format!("failed to read base balance for '{acct}': {e}"))?;
        let quote_bal = eng
            .quote_ledger()
            .get_balance(&quote_account_id(acct))
            .map_err(|e| format!("failed to read quote balance for '{acct}': {e}"))?;
        println!("BAL {acct} base={base_bal} quote={quote_bal}");
    }

    let fee_bal = eng
        .quote_ledger()
        .get_balance(SYS_FEE_QUOTE_ACCOUNT)
        .map_err(|e| format!("failed to read fee balance: {e}"))?;
    let dust = compute_dust_leaked_atomic(eng.base_ledger(), eng.quote_ledger(), &executed_fills);
    let base_rep = eng.base_ledger().verify_invariants();
    let quote_rep = eng.quote_ledger().verify_invariants();
    let conservation_ok = dust == 0 && base_rep.is_green() && quote_rep.is_green();

    println!("FEE_BAL {fee_bal}");
    println!("DUST {dust}");
    println!(
        "CONSERVATION {}",
        if conservation_ok { "OK" } else { "FAIL" }
    );

    Ok(())
}

fn main() {
    let Some(corpus_path) = env::args().nth(1) else {
        eprintln!("usage: diff_runner <corpus_path>");
        process::exit(2);
    };
    if let Err(err) = run(&corpus_path) {
        eprintln!("diff_runner error: {err}");
        process::exit(1);
    }
}
