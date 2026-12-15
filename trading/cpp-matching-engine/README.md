# GC-Exchange C++17 ASan/UBSan Matching Engine

Integer-tick, zero-floating-point C++17 limit order book and double-entry settlement engine aligned with the Rust reference implementation (`GC-Exchange/lab/crates/matching-engine/src/lib.rs`).

## Invariants

- **Pure Integer Arithmetic:** `int64_t` for `price_ticks`, `qty_atomic`, and `fee_bps`; overflow-checked `__int128` for `quote_atomic = (__int128)price_ticks * qty_atomic` and `taker_fee_atomic = (quote_atomic * fee_bps) / 10000`.
- **Strict Price-Time Priority:** `std::map<int64_t, std::deque<Order>>` for bids (highest price first) and asks (lowest price first), FIFO by `seq`.
- **Self-Trade Prevention:** Supports `SelfTradePolicy::CancelResting` and `SelfTradePolicy::RejectTaker` with atomic rollback on rejection.
- **Double-Entry Zero-Dust Settlement:** `AccountBalances` and `MatchingEngine` pre-validate all fills before committing state, enforcing `buyer_quote_delta + seller_quote_delta + fee_delta == 0`, `maker_base_delta + taker_base_delta == 0`, non-negative trader/fee balances, and global base/quote conservation.

## Build & Run Tests (ASan + UBSan)

Compiled with `-Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer`:

```sh
cmake -S /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/trading/cpp-matching-engine \
      -B /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/trading/cpp-matching-engine/build
cmake --build /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/trading/cpp-matching-engine/build
ctest --test-dir /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/trading/cpp-matching-engine/build --output-on-failure
```

## Cross-Language Reference Verification

Verified against the Rust `matching-engine` reference vectors:
- `fee_bps = 15`, Maker Ask `price=50000, qty=10`, Taker Bid `price=50000, qty=4` -> `quote_atomic = 200000`, `taker_fee_atomic = (200000 * 15) / 10000 = 300`, buyer quote delta `-200300`, seller quote delta `+200000`, fee delta `+300`, dust `0`, remaining ask `6`.
- `fee_bps = 33` taker-bid (`303 -> fee 0`) and taker-ask (`1250 -> fee 4`) rounding and double-entry settlement vectors match Rust `exact_fee_rounding_and_atomic_settlement_zero_dust`.
- 200-order deterministic seeded simulation confirms global base/quote conservation, non-negative balances, strict FIFO price-time priority, and zero dust leakage under ASan/UBSan.
