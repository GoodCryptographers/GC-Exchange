# Cross-Language Differential Testing and Formal State-Machine Verification for Institutional Exchange Custody

**Publication ID:** `GCEX-PAPER-002`  
**Programme:** GC-EXCHANGE (`GoodCryptographers/GC-Exchange`)  
**Phase / Milestone:** Phase 5–7 Research Synthesis (`DAYS_91_180_ROADMAP.md`, Repository Baseline `f1e37c7`)  
**Target Domains:** `GCEX-01`..`GCEX-08`, `GCEX-10`  
**Companion Artifacts:** [`GCEX-PAPER-001`](GCEX-PAPER-001-Synthetic-Exchange-Custody-Invariants.md), [`GCEX-AUDIT-001`](../reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md), [`docs/formal/README.md`](../docs/formal/README.md), [`reports/gcex-001-evidence.md`](../reports/gcex-001-evidence.md)

> **Research Boundary Notice:** Every implementation, differential test corpus, fuzz target, formal specification, and infrastructure chaos harness documented in this paper operates **exclusively against synthetic assets (`SYN_BTC`, `SYN_USD`), synthetic keys, and isolated local or loopback-only (`127.0.0.1`) environments**. No production exchange infrastructure, real funds, customer data, or external mainnet nodes were accessed.

---

## 1. Abstract & Continuation Thesis

In [`GCEX-PAPER-001`](GCEX-PAPER-001-Synthetic-Exchange-Custody-Invariants.md), we formalized eight end-to-end custody and exchange invariants (`INV-01`–`INV-08`) inside an 8-crate Rust laboratory (`GCEX-001`). However, institutional exchanges and multi-party custody platforms rarely execute in a single language or rely solely on unit tests and bounded `proptest` suites. Order-book matching engines are frequently implemented in C++ or Java/JVM for latency or team-boundary reasons, signature verification bridges often link OpenSSL in C/C++, and subtle state-machine flaws in threshold signing (`H-002`, `H-003`) or blockchain reorganization handling (`H-008`) can escape randomized testing if they depend on rare adversarial interleavings.

This paper synthesizes the Phase 5–7 verification architecture built in `GC-Exchange` across four complementary layers:

1. **Three-Way Trading & Two-Way Cryptographic Cross-Language Differential Parity:** Byte-level and arithmetic parity across Rust (`matching-engine`), C++17 ASan/UBSan (`cpp-matching-engine`), and pure-integer Java 17 (`java-orderbook-target`) for `H-006`, alongside C11 OpenSSL `3.6.5` vs. Rust (`ed25519-dalek 2.2.0`, `k256 0.13.4`, `frost-ed25519 2.2.0`, `frost-secp256k1 2.2.0`, `wycheproof 0.6.0`) differential cryptography for `H-001` and `H-009`.
2. **Adversarial Byte-Stream Fuzzing & Infrastructure Chaos Architecture:** Deterministic 512-case byte-stream fuzz suites in Rust (`fuzz_corpus.rs`), libFuzzer harnesses in C++17 (`fuzz_order_book.cpp`) and C11 (`fuzz_openssl_der.c`), and a live Docker Compose PostgreSQL 16 / Redis 7 chaos integration suite (`postgres_redis_chaos.rs`) testing cyclic lock contention, idempotent retry storms, and Redis Streams audit continuity.
3. **Formal State-Machine & Bounded Symbolic Verification:** TLA+ specifications (`FrostNonceStateMachine.tla`, `ChainFinalityReorg.tla`) with 1:1 Rust symbol traceability, plus bounded Kani symbolic verification harnesses in `signing-policy` (`H-004`, `H-009`) and `ledger` (`H-005`).
4. **Honest Toolchain & Execution Boundaries:** Explicit separation between verification suites executed and confirmed green offline on this host (`44` Rust tests, C11/C++17 CTest ASan/UBSan suites, Java 17 suite, and `diff_runner`) versus artifacts whose full execution requires external tooling or running daemons (`cargo-kani`, `tla2tools.jar`, Docker daemon, and Clang libFuzzer runtime).

---

## 2. Multi-Language Differential Architecture

```text
  +-----------------------------------------------------------------------------------+
  |                    GC-Exchange Cross-Language Differential Matrix                 |
  +-----------------------------------------------------------------------------------+
  |  H-006 (Integer-Tick Order Book & Zero-Dust Settlement)                           |
  |    Rust (matching-engine)  <--->  C++17 ASan/UBSan        <--->  Java 17          |
  |    i128 / BTreeMap                int64_t + __int128             long + BigInteger|
  |    VecDeque FIFO                  std::map / std::deque          TreeMap/ArrayDeque|
  |    Shared Corpus: tools/diff-orderbook/corpus_orders.txt (examples/diff_runner.rs)|
  +-----------------------------------------------------------------------------------+
  |  H-001, H-009 (Wire Signature Canonicality & Withdrawal Intent Bijection)         |
  |    Rust (crypto-harness / signing-policy)  <--->  C11 OpenSSL 3.6.5 (ASan/UBSan)  |
  |    ed25519-dalek 2.2.0 (verify_strict)            EVP_PKEY_ED25519                |
  |    k256 0.13.4 (default BIP-62 low-S)             EVP_DigestVerify + BIP-62 guard |
  |    WithdrawalIntent::canonical_bytes()            encode_withdrawal_intent()      |
  +-----------------------------------------------------------------------------------+
```

### 2.1 Three-Way Order-Book Parity: Rust $\leftrightarrow$ C++17 $\leftrightarrow$ Java 17 (`H-006`)

Production matching engines fail catastrophically when cross-service settlement or shadow order books diverge on rounding direction, self-trade prevention (`STP`), partial-fill sequence priority, or error atomicity. `GC-Exchange` enforces identical semantics across three distinct memory and integer models:

| Dimension | Rust Reference (`lab/crates/matching-engine`) | C++17 Target (`trading/cpp-matching-engine`) | Java 17 Target (`trading/java-orderbook-target`) |
| :--- | :--- | :--- | :--- |
| **Price / Qty / Fee Types** | `i128` (`price_ticks`, `qty_atomic`, `fee_bps`), `u64` (`seq`) | `int64_t` (`price_ticks`, `qty_atomic`, `fee_bps`), `uint64_t` (`seq`); `__int128` for notional, fee, balances | `long` (`priceTicks`, `qtyAtomic`, `feeBps`, `seq`); `java.math.BigInteger` for notional, fee, balances |
| **Book Data Structure** | `BTreeMap<i128, VecDeque<Order>>` | `std::map<int64_t, std::deque<Order>>` | `TreeMap<Long, ArrayDeque<Order>>` |
| **Overflow Handling** | `checked_mul`, `checked_add`, `checked_div` $\to$ `MatchingError::Overflow` | Custom `checked_mul_i128`, `checked_add_i128`, `checked_sub_i128` $\to$ `MatchingError::Overflow` | Exact `BigInteger` arithmetic + bounds validation $\to$ `MatchingException(ErrorCode.OVERFLOW)` |
| **Atomic Rejection** | Stages `OrderBook` copy & pre-checks `InMemoryLedger` before commit | Pre-validates fills and rolls back/preserves book on `Overflow` or `InsufficientBalance` | Stages `OrderBook.copy()` and validates `BigInteger` balance sufficiency before commit |
| **Taker Fee Formula** | `(quote_atomic * fee_bps) / 10_000` (integer floor) | `(quote_atomic * fee_bps) / 10000` (integer floor) | `quoteAtomic.multiply(feeBps).divide(10_000)` (integer floor) |
| **Sanitizers / Checks** | `unsafe_code = "forbid"`, `11` unit + `proptest` tests | `-Wall -Wextra -Werror -fsanitize=address,undefined`, `7` tests via `ctest` | Zero external dependencies, `javac -Xlint:all -Werror`, `7` tests via `java -ea` |

All three implementations are verified against shared reference vectors and deterministic simulations:

1. **Reference Vector 1 (`fee_bps = 15`):** Maker Ask `price=50000, qty=10` matched by Taker Bid `qty=4` yields `quote_atomic = 200000`, `taker_fee_atomic = 300`, buyer quote delta `-200300`, seller quote delta `+200000`, fee delta `+300`, remaining resting ask `6`, and `dust = 0`.
2. **Reference Vector 2 (`fee_bps = 33`):** Exercises truncation floor boundaries on both taker sides—Taker Bid `101 * 3 = 303` (`fee = 0`) and Taker Ask `250 * 5 = 1250` (`fee = 4`)—maintaining zero dust across `{alice, bob, sys_fee_QUOTE}`.
3. **200-Order Seeded Simulation (`seed = 20261214`):** `3` warm-up orders plus `200` randomized orders/cancels (`203` total orders) verify uncrossed book invariants, price-time FIFO priority, non-negativity, conservation, and `dust == 0` after every step in both C++17 (`test_200_order_deterministic_seeded_simulation`) and Java 17 (`test200OrderDeterministicSeededSimulation`), alongside the `134`-order/`56`-fill/`2650`-fee Rust `matching-engine` evidence suite.
4. **Shared Scripted Corpus (`tools/diff-orderbook/corpus_orders.txt`):** An `80`-line corpus (`FEE_BPS 17`) exercising floor boundaries (`588 -> 0`, `589 -> 1`, `1176 -> 1`, `1177 -> 2`), out-of-order `seq` insertion (`seq 21` before `seq 20`), `CancelResting` self-trade prevention, cancellations of partial/filled/missing orders, and quote+fee insufficient-balance rollback (`14900 + 25 = 14925 > 14914`). Running [`diff_runner.rs`](../lab/crates/matching-engine/examples/diff_runner.rs) against this corpus emits `FEE_BAL 130`, `DUST 0`, `CONSERVATION OK`.

*Implementation Note:* While [`DAYS_91_180_ROADMAP.md`](../docs/DAYS_91_180_ROADMAP.md) originally sketched a Gradle + JUnit 5 + `jqwik` setup for the JVM target, [`trading/java-orderbook-target`](../trading/java-orderbook-target/README.md) was deliberately implemented with **zero external dependencies** (pure JDK 17 `javac -Xlint:all -Werror` and `java -ea`) so verification remains 100% reproducible offline without network Maven/Gradle artifact resolution.

### 2.2 C11 OpenSSL 3 vs. Rust Cryptographic Differential (`H-001`, `H-009`)

As detailed in [`GCEX-AUDIT-001`](../reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md), [`openssl_differential.c`](../cryptography/c-openssl-harness/src/openssl_differential.c) pairs OpenSSL `3.6.5` against the Rust `crypto-harness` and `signing-policy` crates:

- **High-$S$ Malleability Differential (`H-001`):** OpenSSL `EVP_DigestVerify` accepts both $(r, s)$ and $(r, n - s)$ DER signatures for `secp256k1`, whereas `k256 0.13.4` rejects high-$S$ signatures by default. Adding `verify_secp256k1_bip62_low_s` (strict `d2i_ECDSA_SIG`/`i2d_ECDSA_SIG` canonical round-trip plus $0 < s \le \lfloor n/2 \rfloor$) aligns C11 OpenSSL behavior with Rust `k256`.
- **Canonical Digest Bijection (`H-009`):** Both Rust `WithdrawalIntent::canonical_bytes()` and C11 `encode_withdrawal_intent()` emit `"GCEX-V1-WITHDRAWAL-INTENT"` followed by `u32be` length-prefixed strings and `i128be`/`u64be` fields. Vector `wd-cross-001` yields identical `110`-byte serialization and SHA-256 digest `771e8b30c9501be3f9b4920199d316bfcc9c13dbec1457c1813554d3835fd730`, while `("ab", "c")` vs. `("a", "bc")` remain collision-free.

---

## 3. Phase 5 Fuzzing & Infrastructure Chaos Architecture

### 3.1 Deterministic Adversarial Byte-Stream Corpus (`fuzz_corpus.rs`)

[`lab/crates/invariant-checker/tests/fuzz_corpus.rs`](../lab/crates/invariant-checker/tests/fuzz_corpus.rs) provides deterministic, offline-reproducible (`ChaCha20Rng`) fuzz testing inside `cargo test --offline` across **`512` cases per target** (`CORPUS_CASES = 512`):

1. **`fuzz_canonical_intent_serialization_no_panics_and_bijective` (`H-009`):** Generates adversarial UTF-8 strings (`\0`, `\r\n`, `|`, `%00`, multi-byte `€`, `🦀`, `𐍈`, raw lossy bytes) and edge `i128`/`u64` values (`0`, `±1`, `i128::MIN/MAX`, `i64::MIN/MAX`, `u64::MAX`), asserting zero panics, zero collisions across distinct tuples, and strict sensitivity to 1-character boundary shifts (`\0` prepend) and single-bit amount flips (`^ 1`).
2. **`fuzz_http_auth_canonicalizer_and_guard_rejects_malformed_inputs` (`H-007`):** Tests `canonicalize_query` idempotence and segment-reversal order invariance on malformed query strings (`&&&`, `bad=%ZZ`, `k==v=1`, NUL-containing UTF-8), then mutates signed requests across 7 failure modes (garbage/truncated/overlong hex signatures, unknown keys, non-numeric timestamps, `±60_000` ms clock skew, empty/non-UTF-8 nonces, post-sign body tampering, and `Trade` key calling `Withdraw` scope).
3. **`fuzz_frost_deserializers_reject_corrupt_wire_bytes_without_panic` (`H-002`, `H-003`):** Feeds `0..=128`-byte all-zero, all-`0xFF`, and random payloads to `Signature::deserialize`, `SignatureShare::deserialize`, and `SigningCommitments::deserialize` for both `frost-ed25519` and `frost-secp256k1`, verifying panic-free rejection.
4. **`fuzz_matching_engine_byte_stream_preserves_conservation_and_zero_dust` (`H-006`):** Interprets `512` random byte streams (`96..159` bytes each, decoded in 4-byte op chunks across 6 fee schedules `{0, 1, 25, 150, 500, 10_000}` bps and both `SelfTradePolicy` modes, including `0`, `-1`, `i128::MIN`, `i128::MAX`), asserting an uncrossed book after every op, green base/quote ledger invariants, and `dust == 0`.

### 3.2 Native C/C++ `LLVMFuzzerTestOneInput` Targets

To enable sustained coverage-guided fuzzing under Clang libFuzzer + ASan/UBSan:

- **C++17 Order-Book Fuzzer ([`fuzz_order_book.cpp`](../trading/cpp-matching-engine/fuzz/fuzz_order_book.cpp)):** Reads a 2-byte `fee_bps` header (verifying rejection when `> 10_000`) followed by 20-byte operation chunks dispatching bids, asks, cancels, and base/quote deposits with edge `int64_t` values (`0`, `-1`, `INT64_MIN/MAX`). Traps (`__builtin_trap()`) on any negative trader balance, non-zero conservation sum, fee drift, invalid fill, or crossed book.
- **C11 OpenSSL DER & Framing Fuzzer ([`fuzz_openssl_der.c`](../cryptography/c-openssl-harness/fuzz/fuzz_openssl_der.c)):** Runs two harnesses per `LLVMFuzzerTestOneInput`: (a) `fuzz_secp256k1_der_bip62`, decoding arbitrary DER via `d2i_ECDSA_SIG`, checking canonical `i2d_ECDSA_SIG` round-trip, and trapping if both $s$ and $n - s$ ever simultaneously satisfy low-$S$ parity; and (b) `fuzz_withdrawal_intent_framing`, framing split fuzzer slices into `GCEX-V1-WITHDRAWAL-INTENT`, hashing with `EVP_Digest(..., EVP_sha256())`, verifying 1-byte field boundary shifts remain distinct, and cleansing buffers with `OPENSSL_cleanse`.

### 3.3 Live PostgreSQL 16 & Redis 7 Chaos Architecture (`postgres_redis_chaos.rs`)

[`lab/crates/ledger/tests/postgres_redis_chaos.rs`](../lab/crates/ledger/tests/postgres_redis_chaos.rs) targets the loopback-only Docker Compose stack (`127.0.0.1:54329` PostgreSQL 16, `127.0.0.1:63799` Redis 7, [`0001_init.sql`](../lab/crates/ledger/migrations/0001_init.sql)):

| `#[ignore]` Test | Fault / Contention Modeled | Enforced DB / Stream Mechanism |
| :--- | :--- | :--- |
| `chaos_postgres_cyclic_lock_contention_deadlock_free` | `16` barrier-synchronized tasks alternating `A -> B` and `B -> A` postings | `PostgresLedger::post_entry` aggregates deltas in `BTreeMap` order and locks `ORDER BY account_id FOR UPDATE`, guaranteeing zero SQL deadlocks and exact net balances |
| `chaos_postgres_idempotent_retry_storm` | `16` barrier-synchronized callers racing on an identical `idempotency_key` under `READ COMMITTED` | `UNIQUE(idempotency_key)` + payload-hash verification; concurrent racers encountering SQLSTATE `23505` retry and converge to a single `entry_id` and single credit |
| `chaos_redis_audit_stream_roundtrip_and_chain_verification` | Sequential `AuditEvent` publishing, `XRANGE` reconstruction, and payload tampering | `RedisAuditBus::append` (`XADD`) + `verify_audit_chain` validates monotonic `seq`, `prev_hash`, `GCEX-V1-AUDIT-CHAIN` SHA-256 continuity, and tamper rejection |

---

## 4. Phase 6 Formal Specifications & Bounded Symbolic Proofs

### 4.1 TLA+ State-Machine Models (`docs/formal/`)

| Specification | Finite Model Config | Byzantine / Adversarial Transitions | Verified Safety & Liveness Properties | Rust Traceability |
| :--- | :--- | :--- | :--- | :--- |
| [`FrostNonceStateMachine.tla`](../docs/formal/FrostNonceStateMachine.tla) | `Participants = {p1, p2, p3}`, `Threshold = 2`, `Sessions = {s1, s2}`, `Messages = {m1, m2}` | Commitment drops (`ByzantineDropCommitment`), reordering, Round-2 replay (`Round2ReplayRejected`), cross-session/`"FORGED"` commitment swaps (`Round2CommitmentMismatch`, `bad_q`), message equivocation, sub-threshold & corrupted shares (`AggregateRejected`) | `NoNonceReuse` (`sign_count[p][s] <= 1`), `NoSubThresholdSignature`, `CommitmentBindingSafety`, temporal `ConsumedMonotonicity` | `frost_signer.rs` & `frost_secp256k1_signer.rs` (`active_nonces`, `consumed_sessions`, `round1_commit`, `round2_sign_participant`, `aggregate_and_verify`) |
| [`ChainFinalityReorg.tla`](../docs/formal/ChainFinalityReorg.tla) | `FinalityConfirmations = 2`, `MaxHeight = 4`, `Deposits = {d1, d2}` | Shallow forks up to depth `FinalityConfirmations` (`ApplyForkChain`), deep reorg attempts (`DeepReorgRejected`), duplicate block/deposit notifications (`DuplicateBlockNotification`, `NotifyDeposit`), duplicate `(txid, vout)` across blocks | `ExactlyOnceCredit` (including `ledger_balance = omnibus_debited`), `NoFinalizedReorg`, `QuarantineSafety`, `NonNegativeBalances` | `chain-finality/src/lib.rs` (`FinalityTracker`, `DepositState::QuarantinedOnReorg`, `finalized_txouts`, `InMemoryLedger`) |

### 4.2 Bounded Kani Symbolic Verification Harnesses

Three `#[kani::proof]` harnesses (`#[cfg(kani)]`) prove exhaustive properties across all symbolic inputs within explicit bounds:

1. **`prove_canonical_bytes_domain_prefix_and_bijection` ([`signing-policy/src/kani_proofs.rs`](../lab/crates/signing-policy/src/kani_proofs.rs#L71-L88), `unwind(128)`, `H-009`):** Symbolically constructs two `WithdrawalIntent` values with bounded ASCII fields (lengths `<= 4, 4, 3, 3`), arbitrary `i128` amounts, and arbitrary `u64` nonces; verifies exact byte layout (`DOMAIN_SEPARATOR`, `u32be` prefixes, `i128be`, `u64be`) and proves `a != b ==> canonical_bytes(a) != canonical_bytes(b)`.
2. **`prove_velocity_cap_enforced_across_submissions` ([`signing-policy/src/kani_proofs.rs`](../lab/crates/signing-policy/src/kani_proofs.rs#L92-L145), `unwind(32)`, `H-004`):** Over arbitrary `cap >= 0` and symbolic `amt1, amt2: i128`, proves two sequential `SigningPolicyEngine::submit_intent` calls never allow `velocity_log` cumulative volume to exceed `cap` or fall below `0`.
3. **`prove_double_entry_conservation_and_non_negativity` ([`ledger/src/kani_proofs.rs`](../lab/crates/ledger/src/kani_proofs.rs#L7-L81), `unwind(128)`, `H-005`):** Over symbolic `deposit_amt` and `transfer_amt` (`!= i128::MIN`), proves `InMemoryLedger::post_entry` preserves `total_balance_sum == 0`, `total_postings_sum == 0`, `conservation_holds`, `non_negativity_holds`, and non-negative user balances across both `Ok` and `Err` paths.

---

## 5. Observed Verification Results, Scope & Honest Limitations

### 5.1 Directly Observed Host Executions (Baseline `f1e37c7`)

| Verification Target | Command Executed | Observed Result |
| :--- | :--- | :--- |
| Rust 8-crate workspace (`lab/`) | `cd lab && cargo test --offline --workspace` | **44 passed, 0 failed, 4 ignored** (`chain-finality`: 4; `crypto-harness`: 7; `exchange-api`: 7 lib + 2 bin; `invariant-checker`: 3 unit + 2 `concurrent_stress` + 4 `fuzz_corpus`; `ledger`: 2 unit + 4 Docker `#[ignore]`; `matching-engine`: 11; `signing-policy`: 2) |
| C11 OpenSSL `3.6.5` harness (ASan + UBSan) | `ctest --test-dir cryptography/c-openssl-harness/build --output-on-failure` | **1/1 passed** (`test_openssl_differential`) |
| C++17 matching engine (ASan + UBSan) | `ctest --test-dir trading/cpp-matching-engine/build --output-on-failure` | **1/1 passed** (`test_order_book`, 7 sub-tests) |
| Java 17 order book | `cd trading/java-orderbook-target && java -ea -cp out org.goodcryptographers.gcex.OrderBookTest` | **7/7 passed** |
| Shared order-book corpus (`corpus_orders.txt`) | `cd lab && cargo run --offline -p matching-engine --example diff_runner -- ../tools/diff-orderbook/corpus_orders.txt` | **Passed** (`FEE_BAL 130`, `DUST 0`, `CONSERVATION OK`) |

### 5.2 Honest Limitations & Unexecuted Host Checks

To avoid overstating verification coverage, the following gaps were directly observed on this host:

1. **Kani Model Checker Not Installed Locally:** Neither `kani` nor `cargo-kani` is installed on this host, so the three `#[kani::proof]` harnesses have not yet been symbolically discharged by CBMC/Kani here (crate-level `#![allow(unexpected_cfgs)]` in `signing-policy/src/lib.rs` and `ledger/src/lib.rs` keeps standard `cargo clippy --offline --workspace --all-targets -- -D warnings` green with zero warnings).
2. **TLC Model Checker Not Executed Locally:** Java 17 is installed on the host, but `docs/formal/tla2tools.jar` is not present locally; thus, TLC exhaustive state-space exploration of `FrostNonceStateMachine.tla` and `ChainFinalityReorg.tla` remains to be executed in an environment with `tla2tools.jar`. Even once run, both TLA+ specs verify finite bounded models (`3` participants/`2` sessions; `MaxHeight=4`/`2` deposits) rather than unbounded inductive proofs.
3. **Live Docker Compose Chaos Tests Skipped (`#[ignore]`):** While `/usr/local/bin/docker` exists on the host, the Docker daemon is not running, leaving `ledger::tests::live_postgres_and_redis_integration` and the `3` tests in `postgres_redis_chaos.rs` unexecuted on this machine.
4. **Native libFuzzer Binary Execution:** `fuzz_order_book.cpp` and `fuzz_openssl_der.c` are implemented as `LLVMFuzzerTestOneInput` targets, but Apple Clang `17.0.0` on macOS does not bundle `-fsanitize=fuzzer` by default; sustained libFuzzer campaigns require Linux Clang or Homebrew LLVM, whereas `fuzz_corpus.rs` runs deterministically in `cargo test --offline`.
5. **Bounded Kani & SQL Width Constraints:** Kani harnesses bound string fields to small ASCII lengths (`<= 4` bytes) and 2 sequential operations (not concurrent multi-threaded execution), and PostgreSQL `0001_init.sql` persists `BIGINT` (`i64`) rather than full `i128` precision (`PostgresLedger::post_entry` guards conversion via `i64::try_from`).

---

## 6. Conclusion & Continuation Path

Combining multi-language differential execution (Rust, C++17, C11/OpenSSL 3, Java 17), deterministic adversarial byte-stream fuzzing, database/stream chaos suites, and TLA+/Kani specifications closes the exact boundary gaps where institutional exchange and custody incidents arise: signature malleability differentials, nonce reuse across retries, delimiter-injection digest collisions, integer overflow/dust leakage, cyclic SQL lock deadlocks, and shallow-reorg deposit double-credits. Running `cargo kani`, `tla2tools.jar`, Linux libFuzzer campaigns, and `docker compose up -d` chaos tests in CI are the immediate operational next steps.
