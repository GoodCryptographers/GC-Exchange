# GCEX-AUDIT-002: Cross-Language Order-Book Parity, Atomic Settlement & Chain Finality Boundary Audit

- **Audit ID:** `GCEX-AUDIT-002`
- **Programme / Phase:** `GC-EXCHANGE` (`GoodCryptographers/GC-Exchange`) — Phase 7+ Cross-Language, Durability & Finality Verification
- **Repository Baseline:** Commit `febab61` (`Add ASan/UBSan fuzz-smoke CI job and TLA+ spec checks`; evidence bundle [`reports/gcex-001-evidence.json`](gcex-001-evidence.json) generated at `a5cf8f3`, deterministic seed `20261214`)
- **Scope & Disclosure Classification:** **Public / Sanitized Boundary Analysis.** All findings and design notes documented in this report describe **cross-language parity boundaries, integer-width/rounding invariants, concurrency locking requirements, and distributed failure-mode trade-offs** observed inside the isolated synthetic laboratory. **None of the items below are zero-day CVEs or vulnerabilities in external/upstream software or live exchanges.**

> **Research Boundary Notice:** All order books, balances, settlements, Redis audit streams, PostgreSQL replay tables, API signing keys, and blockchain reorganizations analyzed here were executed strictly on synthetic data inside isolated local builds (`lab/`, `trading/`, `web/`, `docs/formal/`). No live exchange infrastructure, production custody systems, real user funds, or external networks were targeted.

---

## 1. Executive Summary

While [`GCEX-AUDIT-001`](GCEX-AUDIT-001-Open-Source-Crypto-Differential.md) audited cryptographic primitive verification differentials across Rust and OpenSSL 3, production exchange correctness equally depends on **deterministic matching, double-entry settlement atomicity, multi-replica coordination, API replay durability, and blockchain reorg handling**. This audit evaluates those five boundaries across four language implementations (`Rust`, `C++17`, `Java 17`, and `ES2022 BigInt`), PostgreSQL 16, Redis 7, and TLA+ formal specifications:

1. **4-Language Order-Book & Fixed-Point Boundary:** `Rust` (`matching-engine`), `C++17` (`cpp-matching-engine`), `Java 17` (`java-orderbook-target`), and `ES2022 BigInt` (`web/js/engine.js`) all enforce zero floating point, FIFO price-time priority, basis-point floor division (`17 bps` test boundary), and zero-dust double-entry balance checks. Three minor interface/boundary divergences are documented (`DuplicateOrderId` enforcement, integer-width envelopes, and `ioc` order support in `web/js/engine.js`), while 3-way `Rust / C++17 / Java 17` differential testing matches byte-for-byte across all `54` canonical output lines.
2. **Single-Transaction Atomic Settlement (`settle_fill_atomic`):** Both base and quote legs of a matched fill commit inside one PostgreSQL transaction under a fill-scoped advisory lock (`pg_advisory_xact_lock(hashtextextended($1, 99))`), deterministic `ORDER BY account_id FOR UPDATE` row locking, asset-disjointness/homogeneity checks, `settled_fills` idempotency, and transactional `audit_outbox` insertion.
3. **Multi-Replica Outbox Locking & Hash-Chain Recovery:** `PostgresAuditOutbox::deliver_one` serializes concurrent relay replicas via a stream-scoped PostgreSQL advisory lock (`hashtextextended($1, 77)`), recovers `(last_seq, last_entry_hash)` via `XREVRANGE`, appends framed `GCEX-V1-AUDIT-CHAIN` events via `XADD`, and updates `delivered_at` only after Redis succeeds. We document the residual crash window between `XADD` completion and PostgreSQL `COMMIT` (at-least-once delivery requiring idempotent consumer deduplication).
4. **Shared PostgreSQL API Replay Store (`api_replay_nonces`):** `ApiAuthGuard::verify_http_request_at_async` enforces `ed25519-dalek` `verify_strict` *before* touching PostgreSQL, then persists `(key_id, nonce)` in `api_replay_nonces` (`ON CONFLICT DO NOTHING`) to stop cross-replica replay. We note that the `COUNT(*)` capacity check under default `READ COMMITTED` is soft under extreme concurrency, whereas replay rejection itself is strictly enforced by the composite primary key.
5. **Shallow-Reorg Finality & Exactly-Once Deposit Crediting:** `FinalityTracker` tracks pending deposits by `(txid, vout, block_hash)` and finalized outputs by `(txid, vout)`, quarantines orphaned pending deposits (`QuarantinedOnReorg`), and rejects deep reorgs (`DeepReorgRejected`), traced 1:1 to [`ChainFinalityReorg.tla`](../docs/formal/ChainFinalityReorg.tla).

---

## 2. Evaluated Components & Cross-Language Matrix

All paths and symbols below are verified directly against the repository at commit `febab61`.

| Subsystem | Language / Runtime | Primary Source | Key Symbols / Tables |
| :--- | :--- | :--- | :--- |
| Reference matching engine | Rust (`unsafe_code = "forbid"`) | [`lab/crates/matching-engine/src/lib.rs`](../lab/crates/matching-engine/src/lib.rs) | `OrderBook`, `MatchingEngine`, `compute_taker_fee_atomic`, `settle_fill`, `settle_fills_postgres` |
| Native differential engine | C++17 (ASan/UBSan) | [`order_book.hpp`](../trading/cpp-matching-engine/include/order_book.hpp), [`order_book.cpp`](../trading/cpp-matching-engine/src/order_book.cpp) | `gcex::OrderBook`, `gcex::AccountBalances`, `gcex::MatchingEngine`, `checked_*_i128` |
| JVM differential target | Java 17 (`-Xlint:all -Werror`) | [`OrderBook.java`](../trading/java-orderbook-target/src/main/java/org/goodcryptographers/gcex/OrderBook.java), [`MatchingEngine.java`](../trading/java-orderbook-target/src/main/java/org/goodcryptographers/gcex/MatchingEngine.java) | `OrderBook`, `MatchingEngine`, `computeTakerFeeAtomic`, `applyFillsStaged` |
| Browser/Node simulator | ES2022 (`BigInt`) | [`web/js/engine.js`](../web/js/engine.js) | `OrderBook`, `DoubleEntryLedger`, `MatchingEngine`, `AuditBus`, `FrostCustodyEngine` |
| 3-way parity runner | Bash + Cargo + CMake + `javac` | [`tools/diff-orderbook/verify_3way_diff.sh`](../tools/diff-orderbook/verify_3way_diff.sh) | [`corpus_orders.txt`](../tools/diff-orderbook/corpus_orders.txt) (`FEE_BPS 17`) |
| Durable double-entry ledger & outbox | Rust + PostgreSQL 16 + Redis 7 | [`lab/crates/ledger/src/lib.rs`](../lab/crates/ledger/src/lib.rs), [`0001_init.sql`](../lab/crates/ledger/migrations/0001_init.sql) | `PostgresLedger::settle_fill_atomic`, `PostgresAuditOutbox::deliver_one`, `RedisAuditBus::recover_from_stream`, `spawn_background_relay` |
| Scoped Ed25519 API auth | Rust + PostgreSQL 16 | [`lab/crates/exchange-api/src/auth.rs`](../lab/crates/exchange-api/src/auth.rs) | `ApiAuthGuard::verify_http_request_at_async`, `api_replay_nonces`, `require_scope_middleware` |
| Chain finality & shallow reorg | Rust + TLA+ | [`lab/crates/chain-finality/src/lib.rs`](../lab/crates/chain-finality/src/lib.rs), [`ChainFinalityReorg.tla`](../docs/formal/ChainFinalityReorg.tla) | `FinalityTracker`, `DepositState::QuarantinedOnReorg`, `ChainError::DeepReorgRejected` |

---

## 3. Boundary Findings & Cross-Language Analysis

### 3.1 Boundary 1 (`GCEX-04` / `H-006`): 4-Language Matching Engine & Zero-Dust Fixed-Point Parity

#### Integer Representation & Arithmetic Safety

| Implementation | `price_ticks` / `qty_atomic` | `quote_atomic` / `taker_fee_atomic` | `seq` Ordering | Overflow Guard |
| :--- | :--- | :--- | :--- | :--- |
| Rust (`matching-engine`) | `i128` | `i128` (`BPS_DENOMINATOR = 10_000`) | `u64` (`partition_point`, `lib.rs:343`) | `checked_mul` / `checked_add` / `checked_sub` / `checked_div` (`lib.rs:123-132, 204-292`) |
| C++17 (`cpp-matching-engine`) | `int64_t` | `__int128` (`kBpsDenominator = 10000`) | `uint64_t` (`std::upper_bound`, `order_book.cpp:262-267`) | `checked_add_i128`, `checked_sub_i128`, `checked_mul_i128` (`order_book.hpp:25-78`) |
| Java 17 (`java-orderbook-target`) | `long` | `BigInteger` (`BPS_DENOMINATOR = 10_000L`) | `Long.compareUnsigned` (`OrderBook.java:237, 244`) | Arbitrary-precision `BigInteger` notional & fee (`OrderBook.java:48-55, 198-200`) |
| ES2022 (`web/js/engine.js`) | `BigInt` | `BigInt` (`BPS_DENOMINATOR = 10_000n`) | JS `number` (`seq`, `engine.js:659, 775-781`) | Arbitrary-precision `BigInt` (`engine.js:569-576, 734-735`) |

- **Fee Rounding & Zero-Dust Conservation:** Every engine computes taker fees using integer truncating floor division `(quote_atomic * fee_bps) / 10_000`. On a bid taker fill, `taker_debit = quote_atomic + taker_fee_atomic`, maker receives `quote_atomic`, and `sys_fee_QUOTE` receives `taker_fee_atomic` (`-taker_debit + quote + fee == 0`). On an ask taker fill, maker pays `quote_atomic`, taker receives `quote_atomic - taker_fee_atomic`, and `sys_fee_QUOTE` receives `taker_fee_atomic` (`-quote + (quote - fee) + fee == 0`).
- **Self-Trade Prevention (STP):** All four implementations inspect the front resting maker (`account_id` match) and support `CancelResting` (pop and record cancelled resting order, removing empty price levels) and `RejectTaker` (abort without mutating the book via clone/copy staging: Rust `lib.rs:211-214`, C++ `order_book.cpp:138-144`, Java `OrderBook.java:149-153`, JS `engine.js:694-698`).
- **Observed Cross-Language Boundary Differences (Non-Divergent on Valid Corpus):**
  1. *Duplicate active `order_id` guard:* Rust `OrderBook::submit_order_with_policy` (`lib.rs:200-202`) rejects duplicate active IDs with `MatchingError::DuplicateOrderId`. C++17 (`order_book.cpp:115-145`), Java 17 (`OrderBook.java:128-154`), and JS (`engine.js:683-699`) rely on callers to guarantee unique active IDs.
  2. *Integer-width envelope:* Rust accepts `i128` order fields at the matching layer (while `ledger` enforces `MAX_ATOMIC_AMOUNT = i64::MAX` in `lab/crates/ledger/src/lib.rs:163`), whereas C++17 and Java 17 cap order `price_ticks`/`qty_atomic` at signed 64-bit (`int64_t` / `long`).
  3. *Immediate-or-Cancel (`ioc`) flag:* `web/js/engine.js:760` skips resting unfilled remainder when `order.ioc` is truthy; Rust, C++17, and Java 17 implement resting limit orders only.
  4. *Staged ledger rollback on insufficient quote+fee:* On corpus case `o_dave_fee_edge` (`corpus_orders.txt:75-77`, where `quote = 14900 <= 14914` but `quote + fee = 14925 > 14914`), all three differential engines reject atomically without mutating resting orders or balances.
- **3-Way Differential Parity Evidence:** [`verify_3way_diff.sh`](../tools/diff-orderbook/verify_3way_diff.sh) builds C++17 (`cpp_diff_runner` with ASan/UBSan), compiles Java 17 with `-Xlint:all -Werror`, executes Rust (`matching-engine --example diff_runner`), and asserts `diff -u` returns empty across all three outputs over [`corpus_orders.txt`](../tools/diff-orderbook/corpus_orders.txt). Boundary coverage includes odd `FEE_BPS 17` floor-division thresholds (`588 -> 0`, `589 -> 1`, `1176 -> 1`, `1177 -> 2`), multi-maker partial fills, `CancelResting` STP, out-of-order `seq` insertion (`seq 20` after `seq 21`, verifying Java's `Long.compareUnsigned` parity), cancellations, invalid price/quantity rejections, and the `quote + fee` rollback edge. As recorded in [`docs/HANDOFF_GEMINI_GCEX.md`](../docs/HANDOFF_GEMINI_GCEX.md#L240), all **`54` canonical output lines** are byte-for-byte identical.

---

### 3.2 Boundary 2 (`GCEX-05`): Double-Entry PostgreSQL Atomic Settlement

`PostgresLedger::settle_fill_atomic` ([`lab/crates/ledger/src/lib.rs:772-987`](../lab/crates/ledger/src/lib.rs#L772-L987)) and `matching_engine::settle_fills_postgres` ([`lab/crates/matching-engine/src/lib.rs:550-577`](../lab/crates/matching-engine/src/lib.rs#L550-L577)) bind multi-asset trade settlement into a single PostgreSQL 16 ACID transaction:

1. **Shape & Payload Binding:** Validates both `base_postings` and `quote_postings` via `validate_postings_shape` (`len >= 2`, non-zero, within `[-i64::MAX, i64::MAX]`, sum strictly `0`). Computes `payload_hash = SHA-256(base_hash || ":" || quote_hash)` over canonical sorted posting hashes (`lib.rs:165-178, 779-785`).
2. **Fill-Scoped Advisory Serialization:** Executes `SELECT pg_advisory_xact_lock(hashtextextended($1, 99))` keyed on `req.fill_id` (`lib.rs:793-797`) before querying `settled_fills` ([`0001_init.sql:86-92`](../lab/crates/ledger/migrations/0001_init.sql#L86-L92)), eliminating race-driven `23505` unique violations under concurrent duplicate settlement calls.
3. **Idempotency vs. Conflict Rejection:** If `settled_fills` already contains `fill_id`, an identical `payload_hash` returns the persisted `SettledFillReceipt` cleanly without double-posting or emitting a duplicate outbox event; a mismatched `payload_hash` aborts with `LedgerError::IdempotencyConflict` (`lib.rs:799-823`).
4. **Disjoint Assets & Deadlock-Free Lock Ordering:** Enforces `base_accounts.is_disjoint(&quote_accounts)` (`lib.rs:848-850`), collects all account IDs across both legs into a sorted `BTreeMap`, and locks them in a single query:
   ```sql
   SELECT account_id, asset, kind, balance_atomic
   FROM accounts
   WHERE account_id = ANY($1)
   ORDER BY account_id
   FOR UPDATE
   ```
   (`lib.rs:852-859`). Deterministic lexicographic lock ordering eliminates cyclic lock-wait deadlocks (mirrored by `post_entry_inner` at `lib.rs:577-583` and `submit_durable_withdrawal` at `lib.rs:1075-1081`).
5. **Non-Negativity, Asset Homogeneity & Atomic Rollback:** Checks asset homogeneity within each leg and `base_asset != quote_asset`, checks `bal.checked_add(delta)` and `kind != "SystemOmnibus" && next_bal < 0` (`lib.rs:867-903`), then inserts both `journal_entries`, `idempotency_keys`, `postings`, balance `UPDATE`s, the `settled_fills` row, and one `MATCH_FILL_SETTLED` row in `audit_outbox` before `tx.commit()` (`lib.rs:913-984`). PostgreSQL enforces defense-in-depth with `CHECK (kind = 'SystemOmnibus' OR balance_atomic >= 0)` ([`0001_init.sql:10`](../lab/crates/ledger/migrations/0001_init.sql#L10)). Verified by live test `postgres_atomic_match_settlement_idempotency_conflict_and_rollback` ([`postgres_settlement_live.rs:102`](../lab/crates/matching-engine/tests/postgres_settlement_live.rs#L102)).

> **Boundary Note (Multi-Fill Batches):** `settle_fills_postgres` commits **one ACID transaction per fill** (`matching-engine/src/lib.rs:558-575`). If a single taker order generates `k` fills and fill `j < k` fails with `InsufficientBalance`, fills `1..j-1` would already be committed unless the caller pre-checks cumulative balances (as in-memory `MatchingEngine::submit_order_with_policy` does via `precheck_batch_ledger`, `matching-engine/src/lib.rs:758-759`) or reserves funds in escrow prior to matching.

---

### 3.3 Boundary 3 (`GCEX-10` / `H-010`): Multi-Replica Outbox Advisory Locking & Redis Streams Hash-Chain Recovery

- **Transactional Outbox & Chain Format:** Ledger mutations and pending `audit_outbox` rows commit in the same PostgreSQL transaction ([`0001_init.sql:62-73`](../lab/crates/ledger/migrations/0001_init.sql#L62-L73)). Every audit event hash uses domain-separated length-prefixed framing (`"GCEX-V1-AUDIT-CHAIN"`, `u64` BE `seq`, `u32` BE length-prefixed `correlation_id`, `event_type`, `payload_json`, and `prev_hash`) in Rust (`compute_audit_hash`, [`lab/crates/ledger/src/lib.rs:1375-1393`](../lab/crates/ledger/src/lib.rs#L1375-L1393)) and JavaScript (`computeAuditHash`, [`web/js/engine.js:313-323`](../web/js/engine.js#L313-L323)).
- **Serialized Multi-Replica Relay:** `PostgresAuditOutbox::deliver_one` ([`lab/crates/ledger/src/lib.rs:1656-1702`](../lab/crates/ledger/src/lib.rs#L1656-L1702)):
  1. Acquires `pg_advisory_xact_lock(hashtextextended($1, 77))` scoped to `redis.stream_key()` (`lib.rs:1663-1667`), preventing multiple API replicas running `spawn_background_relay` (`lib.rs:1723-1753`) from racing on `seq` or `prev_hash`.
  2. Selects the oldest undelivered row with `ORDER BY outbox_id LIMIT 1 FOR UPDATE` (`lib.rs:1669-1674`).
  3. Calls `RedisAuditBus::recover_from_stream()` (`XREVRANGE <stream_key> + - COUNT 1`, `lib.rs:1491-1526`) to reload `(last_seq, last_entry_hash)` from Redis before appending.
  4. Executes `XADD` (`lib.rs:1547-1566`) and advances in-memory `(seq, entry_hash)` only after Redis acknowledges the write (`lib.rs:1569-1570`).
  5. Marks `UPDATE audit_outbox SET delivered_at = NOW() WHERE outbox_id = $1` and commits (`lib.rs:1693-1700`).
- **Live Verification:** Exercised by `chaos_redis_audit_stream_recovery_across_restart` and `chaos_multi_replica_outbox_relay_preserves_hash_chain` ([`postgres_redis_chaos.rs:361, 405`](../lab/crates/ledger/tests/postgres_redis_chaos.rs#L361)).
- **Residual Distributed Boundary (At-Least-Once Crash Window):** Because Redis `XADD` and PostgreSQL `COMMIT` cannot share a single 2PC transaction, a hard process crash or network partition *after* `XADD` succeeds and *before* PostgreSQL commits `delivered_at` leaves `delivered_at IS NULL`. The next relay worker will recover the new Redis tail and append the same outbox row again with `seq + 1`. The SHA-256 hash chain stays strictly valid and unbroken, **but downstream audit consumers must deduplicate on `(outbox_id / correlation_id, event_type, payload_json)`** if exactly-once processing is required.

---

### 3.4 Boundary 4 (`GCEX-07` / `H-007`): Shared PostgreSQL API Replay Protection

`ApiAuthGuard` ([`lab/crates/exchange-api/src/auth.rs:253-530`](../lab/crates/exchange-api/src/auth.rs#L253-L530)) authenticates requests over domain-separated canonical strings (`GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`):

1. **Pre-DB Validation & Overflow-Safe Skew Check:** Validates required headers, rejects CR/LF injection in `key_id` or `nonce` (`auth.rs:305-310`), checks key registry (`auth.rs:324`), and checks timestamp skew via `now_ms.abs_diff(timestamp_ms)` (`auth.rs:327`), avoiding signed `i64` subtraction overflow across `i64::MIN`/`i64::MAX`.
2. **Strict Ed25519 Verification Before Cache/DB Commit:** `verify_http_request_at_async` calls `verifying_key.verify_strict(...)` (`auth.rs:355-359, 454`) *before* opening a PostgreSQL transaction (`auth.rs:456`), preventing unauthenticated attackers from poisoning future nonces or forcing unnecessary DB write load with invalid signatures.
3. **Shared Cross-Replica Replay Table:** Inside the PostgreSQL transaction, expired rows are pruned (`DELETE FROM api_replay_nonces WHERE expires_at_ms < $1`, `auth.rs:461-465`), capacity is checked against `max_replay_entries` (`auth.rs:478-485`), and `(key_id, nonce, expires_at_ms)` is inserted with `ON CONFLICT (key_id, nonce) DO NOTHING` (`auth.rs:488-500`). Zero rows affected maps deterministically to `AuthError::ReplayDetected` (`401 UNAUTHORIZED`). Verified across separate guard instances by `durable_shared_postgres_replay_blocks_cross_replica_replay` ([`durable_api_live.rs:610`](../lab/crates/exchange-api/tests/durable_api_live.rs#L610)).
4. **Observed Concurrency Boundary:** `SELECT COUNT(*)` (`auth.rs:478`) under default `READ COMMITTED` does not lock the table, so concurrent distinct valid requests could momentarily admit slightly more than `max_replay_entries` rows. This does **not** weaken replay rejection (protected by `PRIMARY KEY (key_id, nonce)` in [`0001_init.sql:80`](../lab/crates/ledger/migrations/0001_init.sql#L80)), though a bounded DoS defense at production scale would pair this with rate limiting or advisory-locked bucket caps.

---

### 3.5 Boundary 5 (`GCEX-07` / `H-008`): `FinalityTracker` Shallow-Reorg Safety & Exactly-Once Deposit Crediting

`FinalityTracker` ([`lab/crates/chain-finality/src/lib.rs:125-763`](../lab/crates/chain-finality/src/lib.rs#L125-L763)) models confirmations (`finality_confirmations >= 1`), shallow reorganizations, and duplicate deposit notifications, mapped 1:1 to [`ChainFinalityReorg.tla`](../docs/formal/ChainFinalityReorg.tla):

- **Dual-Key Deduplication:** Tracks per-block observations in `records: HashMap<(txid, vout, block_hash), DepositRecord>` and permanently finalized outputs in `finalized_txouts: HashMap<(txid, vout), String>` (`lib.rs:121-122, 129-130`). Duplicate block deliveries (`apply_block`, `lib.rs:216-239`), duplicate explicit notifications (`notify_deposit`, `lib.rs:467-499`), and duplicate `(txid, vout)` appearances across unfinalized blocks (`advance_finality`, `lib.rs:688-709`) increment `duplicate_credits_prevented` and never double-credit `InMemoryLedger`.
- **Shallow-Reorg Quarantine:** `apply_fork_chain` (`lib.rs:269-437`) validates fork contiguity, uniqueness of block hashes (`seen_block_hashes`), and positive deposit amounts *before* mutating `canonical_chain`. Orphaned unfinalized suffix blocks (`split_idx..`) are drained, and all `DepositState::PendingConfirmation` entries anchored to orphaned hashes (including those registered via `notify_deposit`) transition deterministically to `DepositState::QuarantinedOnReorg` (`lib.rs:366-411`).
- **Deep-Reorg Rejection:** Any fork targeting `canonical_chain[split_idx].height <= finalized_height` or `orphaned_count > finality_confirmations` is rejected prior to state mutation with `ChainError::DeepReorgRejected` (`lib.rs:346-362`), preserving append-only finalized history (`NoFinalizedReorg`).
- **Ledger Idempotency Key:** On finality (`confirmations = tip_height - blk.height + 1 >= finality_confirmations`), `advance_finality` credits the user from `sys_omnibus_{asset}` using idempotency key `deposit:{txid}:{vout}:{block_hash}` (`lib.rs:711-735`).
- **Formal Traceability (`ChainFinalityReorg.tla` / `ChainFinalityReorg.cfg`):** Configured with `FinalityConfirmations = 2`, `MaxHeight = 4`, `Deposits = {d1, d2}`, checking `TypeOK`, `ExactlyOnceCredit`, `NoFinalizedReorg`, `QuarantineSafety`, and `NonNegativeBalances` ([`ChainFinalityReorg.tla:134-150, 289-327`](../docs/formal/ChainFinalityReorg.tla#L289-L327)).

> **Scope Note (PostgreSQL Persistence):** `FinalityTracker` currently operates against `InMemoryLedger` and `InMemoryAuditBus` for deterministic reorg simulation and `proptest` verification (`lib.rs:135-136`). Persisting `finalized_txouts` and `records` into PostgreSQL with `UNIQUE (txid, vout)` is recommended before integrating any live testnet watcher.

---

## 4. Verification Matrix & Reproducible Commands

| Suite / Artifact | Command | Reference Result |
| :--- | :--- | :--- |
| 3-way Rust / C++17 / Java 17 order-book diff | `bash tools/diff-orderbook/verify_3way_diff.sh` | **PASS:** `54` canonical output lines byte-for-byte identical across Rust, C++17 (ASan/UBSan), and Java 17 (`HANDOFF_GEMINI_GCEX.md:240`) |
| Rust workspace (offline unit + `proptest`) | `cd lab && cargo test --offline --workspace` | **68 passed, 0 failed, 10 ignored** (live Docker tests; `HANDOFF_GEMINI_GCEX.md:238`) |
| Live Docker Compose (PostgreSQL 16 + Redis 7) | `cd lab && cargo test --offline --workspace -- --ignored --test-threads=1` | **10/10 passed** (incl. durable withdrawals, `settle_fill_atomic`, multi-replica outbox relay, `api_replay_nonces`; `HANDOFF_GEMINI_GCEX.md:239`) |
| Web ES2022 BigInt engine suite | `node web/tests/verify_engine.mjs` | **6/6 passed** (`HANDOFF_GEMINI_GCEX.md:241`) |
| Deterministic evidence bundle (`seed = 20261214`) | `cd lab && cargo run --offline -p evidence-reporter -- --output-dir ../reports --seed 20261214` | **PASS (ALL GREEN)** — matching: `134` orders, `56` fills, `2650` fees, `0` dust leaked; finality: `22` blocks, `2` reorgs, `12` finalized, `4` quarantined, `2` duplicates prevented ([`gcex-001-evidence.md`](gcex-001-evidence.md)) |
| TLA+ specs (`FrostNonceStateMachine`, `ChainFinalityReorg`) | `java -cp tla2tools.jar tlc2.TLC -workers auto -config <Spec>.cfg <Spec>.tla` | Invariants defined in [`docs/formal/`](../docs/formal/README.md) (`TypeOK`, `NoNonceReuse`, `CommitmentBindingSafety`, `ExactlyOnceCredit`, `NoFinalizedReorg`, `QuarantineSafety`, `NonNegativeBalances`) |

---

## 5. Summary of Hardening Recommendations

| Area | Status in Synthetic Lab | Recommendation for Production-Grade Systems |
| :--- | :--- | :--- |
| Order ID Uniqueness | Enforced in Rust (`DuplicateOrderId`); caller-enforced in C++17 / Java 17 / JS | Enforce unique active `order_id` uniformly across all implementations or at ingress gateway. |
| Multi-Fill Batch Atomicity | Single-TX per fill in PostgreSQL (`settle_fill_atomic`); staged batch precheck in memory | Escrow maker/taker funds at order acceptance or settle full taker-order fill batches inside one transaction. |
| Outbox Delivery Semantics | Valid SHA-256 chain across multi-replica advisory lock + `XREVRANGE` recovery | Document at-least-once crash window (`XADD` before PG `COMMIT`); deduplicate downstream consumers on correlation/outbox ID. |
| Replay Store Capacity Cap | Replay strictly blocked by `PRIMARY KEY (key_id, nonce)`; soft `COUNT(*)` cap | Pair DB replay table with edge rate limiting or advisory-locked quota counters. |
| Deposit Finality Storage | Verified in memory + `proptest` + TLA+ (`FinalityTracker`) | Back `finalized_txouts` and `records` with a durable `UNIQUE (txid, vout)` table for testnet/mainnet watchers. |
