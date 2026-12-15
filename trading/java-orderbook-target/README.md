# GC-Exchange Java 17 Order-Book Target

Zero-dependency, pure-integer Java 17 limit order book and double-entry settlement engine aligned with the Rust reference (`GC-Exchange/lab/crates/matching-engine/src/lib.rs`) and C++17 target (`GC-Exchange/trading/cpp-matching-engine`).

## Invariants

- **Zero External Dependencies & Zero Floating Point:** Uses only standard Java 17 JDK classes (`long` for prices, quantities, sequence numbers, and `feeBps`; `java.math.BigInteger` for exact notional `priceTicks * qtyAtomic`, taker fee `(quote * feeBps) / 10_000`, and account balances).
- **Strict Price-Time Priority:** `TreeMap<Long, ArrayDeque<Order>>` for bids (`lastEntry()` for highest bid) and asks (`firstEntry()` for lowest ask), FIFO by `seq`.
- **Self-Trade Prevention:** Supports `SelfTradePolicy.CANCEL_RESTING` and `SelfTradePolicy.REJECT_TAKER` with atomic book preservation on rejection.
- **Double-Entry Zero-Dust Settlement:** `MatchingEngine` tracks `{acct}_BASE`, `{acct}_QUOTE`, `sys_omnibus_BASE`, `sys_omnibus_QUOTE`, and `sys_fee_QUOTE` balances, pre-validating cumulative fills on staged copies before committing, enforcing `buyerQuoteDelta + sellerQuoteDelta + feeDelta == 0`, `makerBaseDelta + takerBaseDelta == 0`, non-negativity, and global base/quote conservation.

## Build & Run Tests

The `out/` build output directory is gitignored (`.gitignore`).

```bash
cd /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/trading/java-orderbook-target
rm -rf out && mkdir -p out
javac -Xlint:all -Werror -d out src/main/java/org/goodcryptographers/gcex/*.java src/test/java/org/goodcryptographers/gcex/*.java
java -ea -cp out org.goodcryptographers.gcex.OrderBookTest
```

## 3-Way Rust ↔ C++17 ↔ Java 17 Parity Summary

| Check | Rust (`matching-engine`) | C++17 (`cpp-matching-engine`) | Java 17 (`java-orderbook-target`) |
| --- | --- | --- | --- |
| Integer Arithmetic | `i128` / `u64` | `int64_t` / `__int128` | `long` / `java.math.BigInteger` |
| Price-Time FIFO | `BTreeMap<i128, VecDeque<Order>>` | `std::map<int64_t, std::deque<Order>>` | `TreeMap<Long, ArrayDeque<Order>>` |
| STP Policies | `CancelResting` / `RejectTaker` | `CancelResting` / `RejectTaker` | `CANCEL_RESTING` / `REJECT_TAKER` |
| Vector 1 (`feeBps=15`, `50000 x 4`) | `quote=200000`, `fee=300`, `dust=0` | `quote=200000`, `fee=300`, `dust=0` | `quote=200000`, `fee=300`, `dust=0` |
| Vector 2 (`feeBps=33`) | `303 -> fee=0`, `1250 -> fee=4` | `303 -> fee=0`, `1250 -> fee=4` | `303 -> fee=0`, `1250 -> fee=4` |
| 200-Order Seeded Sim | Zero dust, conservation, FIFO | Zero dust, conservation, FIFO | Zero dust, conservation, FIFO |
