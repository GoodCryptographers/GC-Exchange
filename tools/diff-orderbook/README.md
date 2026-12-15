# 3-Way Cross-Language Differential Orderbook Harness

Verifies byte-for-byte behavioral parity across all three GC-Exchange matching and double-entry settlement engines:

1. **Rust reference** (`lab/crates/matching-engine/examples/diff_runner.rs`)
2. **C++17 ASan/UBSan target** (`trading/cpp-matching-engine/src/diff_runner.cpp`)
3. **Java 17 target** (`trading/java-orderbook-target/src/main/java/org/goodcryptographers/gcex/DiffRunner.java`)

## Usage

```bash
bash tools/diff-orderbook/verify_3way_diff.sh
```

You can also pass a custom corpus file as the first argument:

```bash
bash tools/diff-orderbook/verify_3way_diff.sh path/to/custom_corpus.txt
```

## Corpus Command Protocol

Blank lines and lines starting with `#` are ignored. `FEE_BPS` must appear first.

| Command | Format | Description |
| --- | --- | --- |
| `FEE_BPS` | `FEE_BPS <bps>` | Initializes `MatchingEngine` with integer taker fee in `[0, 10000]`. |
| `REGISTER` | `REGISTER <account_id>` | Registers trader base (`_BASE`) and quote (`_QUOTE`) ledger accounts. |
| `DEPOSIT_BASE` | `DEPOSIT_BASE <account_id> <amount>` | Credits base asset from `sys_omnibus_BASE`. |
| `DEPOSIT_QUOTE` | `DEPOSIT_QUOTE <account_id> <amount>` | Credits quote asset from `sys_omnibus_QUOTE`. |
| `ORDER` | `ORDER <order_id> <account_id> <BID\|ASK> <price_ticks> <qty_atomic> <seq>` | Submits a limit order using `CancelResting` self-trade prevention. |
| `CANCEL` | `CANCEL <order_id>` | Cancels a resting order by ID. |

## Canonical Output & Invariants Checked

- **Per-order execution**: `ORDER <id> OK fills=<n> cancelled=<c> resting=<NONE|qty>`, followed by `FILL maker=<id> taker=<id> maker_acct=<a> taker_acct=<a> price=<p> qty=<q> quote=<qt> fee=<f>` for each fill and `STP_CANCEL <id>` for each self-trade-cancelled resting order; or `ORDER <id> ERR <tag>` on atomic rejection (`INVALID_PRICE`, `INVALID_QTY`, `OVERFLOW`, `SELF_TRADE`, `INSUFFICIENT_BALANCE`, `ACCOUNT_NOT_FOUND`, etc.).
- **Cancellations**: `CANCEL <id> OK qty=<q>` or `CANCEL <id> ERR ORDER_NOT_FOUND`.
- **EOF settlement invariants**:
  - `BAL <account_id> base=<b_amt> quote=<q_amt>` in lexicographical account order.
  - `FEE_BAL <fee_amt>` (`sys_fee_QUOTE` accumulated taker fees).
  - `DUST <dust_leaked>` verifying zero per-fill residual, zero global base/quote sum, and exact fee tally (`0`).
  - `CONSERVATION OK` confirming non-negative trader/fee balances and exact double-entry conservation.
