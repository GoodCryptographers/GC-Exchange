# GC-EXCHANGE Days 91–180 Continuation Roadmap

**Programme Window:** 14 March 2027 – 11 June 2027 (Phases 5–7, following [`90_DAY_ROADMAP.md`](90_DAY_ROADMAP.md))  
**Operating Mode:** Individual-first, Python-free (Rust, C/C++, Java/JVM, TLA+/Kani), isolated synthetic laboratory (`SECURITY.md`, `GOVERNANCE.md`)  
**Baseline Anchor:** `GCEX-001` v0.1 vertical slice & [`GCEX-PAPER-001`](../publications/GCEX-PAPER-001-Synthetic-Exchange-Custody-Invariants.md)

---

## Phase 5: Days 91–120 (14 March – 12 April 2027) — Continuous Fuzzing & Live Infrastructure Chaos

**Objective:** Move beyond bounded `proptest` generators and in-memory concurrency to coverage-guided binary fuzzing and live container fault-injection against PostgreSQL 16 and Redis 7.

### 5.1 Deliverables
- **Coverage-Guided Fuzzing (`cargo-fuzz` / libFuzzer):**
  - Rust `fuzz/` targets for canonical decoders and parsers:
    - `WithdrawalIntent::canonical_bytes` and `ApiAuthGuard` HTTP header/query canonicalizers (`H-007`, `H-009`).
    - Wycheproof-adjacent DER/SEC1 and Ed25519 wire-format fuzz harnesses (`H-001`).
    - `frost-ed25519` and `frost-secp256k1` `SigningCommitments`, `SigningPackage`, and `SignatureShare` deserialization & aggregation harnesses (`H-002`, `H-003`).
    - `OrderBook` / `MatchingEngine` randomized op-stream fuzzing (`H-006`).
  - C/C++ libFuzzer targets under `trading/cpp-matching-engine/` and `cryptography/c-openssl-harness/` compiled with Clang `-fsanitize=fuzzer,address,undefined`.
- **Live Docker Compose Chaos & Crash-Recovery Suite (`lab/`):**
  - Automated Rust integration suite exercising `PostgresLedger` and `RedisAuditBus` under live fault injection (`127.0.0.1:54329` / `127.0.0.1:63799`):
    - Cyclic lock-contention storms (`A -> B` vs. `B -> A`) verifying `ORDER BY account_id FOR UPDATE` deadlock freedom (`H-005`).
    - Simulated mid-transaction PostgreSQL connection drops and retry storms verifying `idempotency_keys` (`H-005`) and `withdrawal_intents` `UNIQUE (account_id, nonce)` (`H-004`).
    - Redis 7 Streams (`XADD` / `XREADGROUP`) consumer kill-and-restart tests verifying unbroken `GCEX-V1-AUDIT-CHAIN` continuity (`H-010`) and deposit finality recovery (`H-008`).

### 5.2 Exit Gate
- Zero panics, sanitizer violations (ASan/UBSan), or invariant regressions across sustained `cargo-fuzz` / libFuzzer corpus runs; reproducible chaos corpus seeds archived and all live Docker Compose integration tests passing.

---

## Phase 6: Days 121–150 (13 April – 12 May 2027) — JVM Order-Book Target & Lightweight Formal Verification

**Objective:** Close the cross-language exchange modeling gap on the JVM and mechanize formal state-machine proofs for threshold nonces and chain finality.

### 6.1 Deliverables
- **JVM / Java Order-Book Target (`trading/java-orderbook-target/`):**
  - Gradle project (Java 21+, zero Python) verified with JUnit 5 and `jqwik` property-based testing, modeling Disruptor-style single-writer integer-tick order matching (`long` / `BigInteger` atomic units, price-time priority, self-trade prevention, and zero-dust basis-point fees).
  - Cross-language differential corpus validating identical fill sequences, fee totals, and zero-dust conservation across Rust (`lab/crates/matching-engine`), C++17 (`trading/cpp-matching-engine`), and Java (`trading/java-orderbook-target`) for `H-006`.
- **Lightweight Formal Verification (`Kani` + `TLA+`):**
  - **Kani Rust Model Checker** harnesses for bounded symbolic verification of:
    - Consume-on-sign single-use nonce transitions in `FrostCustodyCluster` and `FrostSecp256k1Cluster` (`H-002`).
    - `WithdrawalIntent::canonical_bytes` injectivity and integer-overflow absence in `MatchingEngine` / `InMemoryLedger` (`H-005`, `H-006`, `H-009`).
  - **TLA+ Specifications** (`tools/` or `docs/formal/`):
    - Distributed `2-of-3` FROST coordinator-participant state machine modeling network message drop, reorder, and Byzantine $< t$ replay (`H-002`, `H-003`).
    - `FinalityTracker` shallow-reorg safety and `(txid, vout)` exactly-once deposit crediting invariants under arbitrary fork depths (`H-008`).

### 6.2 Exit Gate
- `trading/java-orderbook-target/` passes 100% of JUnit 5 + `jqwik` suites and matches Rust/C++ reference outputs; Kani proof harnesses and TLA+ TLC model checks complete with zero invariant counterexamples.

---

## Phase 7: Days 151–180 (13 May – 11 June 2027) — Authorized Open-Source Audits, Disclosures & `GCEX-PAPER-002`

**Objective:** Apply the validated multi-language and formal verification methodology to real-world open-source custody, cryptographic, and exchange infrastructure under strict ethical scope, culminating in the second flagship publication.

### 7.1 Deliverables
- **Authorized Open-Source & VDP/Bug-Bounty Audits (`GCEX-01`..`GCEX-10`):**
  - Systematic code and differential harness audits of public open-source targets selected from [`research/TAXONOMY_AND_BACKLOG.md`](../research/TAXONOMY_AND_BACKLOG.md) (e.g., threshold-signing libraries, elliptic-curve verification wrappers, open-source custody policy engines, and order-book settlement modules) and any explicitly authorized VDP/bug-bounty scopes.
  - Strictly isolated reproduction harnesses using synthetic keys and local builds only; zero unauthorized live-target testing.
- **Private Findings & Responsible Disclosure:**
  - All candidate or confirmed vulnerabilities documented exclusively inside gitignored `findings-private/` using [`reports/VULNERABILITY_REPORT_TEMPLATE.md`](../reports/VULNERABILITY_REPORT_TEMPLATE.md).
  - Coordinated vendor disclosure via GitHub Security Advisories, vendor PSIRTs, or authorized bounty platforms (`Immunefi` / `HackerOne`), adhering to `ci.yml` git-tracking guards for `findings-private/`.
- **Second Flagship Research Publication (`GCEX-PAPER-002`):**
  - Public technical paper in `publications/` synthesizing cross-language differential fuzzing, formal Kani/TLA+ verification lessons, and anonymized/coordinated post-embargo case studies from Phase 7.

### 7.2 Exit Gate
- All active disclosures tracked cleanly through remediation/embargo windows; `GCEX-PAPER-002` published in `publications/` with reproducible synthetic companion harnesses and clean `cargo test --workspace` + `cargo clippy` + `ctest` + Gradle CI gates.
