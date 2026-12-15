# Formalizing and Testing End-to-End Custody & Threshold-Signing Invariants in Synthetic Exchange Architectures

**Publication ID:** `GCEX-PAPER-001`  
**Programme:** GC-EXCHANGE (`GoodCryptographers/GC-Exchange`)  
**Phase / Milestone:** Phase 4 Flagship Technical Research Report (`GCEX-001` Laboratory v0.1)  
**Target Domains:** `GCEX-01`..`GCEX-07`, `GCEX-10`  
**Evidence Anchor:** [`reports/gcex-001-evidence.md`](../reports/gcex-001-evidence.md) / [`reports/gcex-001-evidence.json`](../reports/gcex-001-evidence.json) (Deterministic Seed `20261214`, Git Commit `077e92c`)

> **Research Boundary Notice:** All experiments, cryptographic keys, threshold shares, accounts, order flows, and block-finality simulations documented in this paper were executed **exclusively against synthetic data inside an isolated, loopback-only laboratory (`lab/`, `cryptography/`, `trading/`)**. No live exchange systems, real funds, customer PII, production credentials, or mainnet RPC endpoints were accessed.

---

## 1. Abstract & Motivation

Centralized cryptocurrency exchanges and institutional custody stacks concentrate catastrophic financial risk across a tightly coupled chain of trust boundaries: external API request authentication, double-entry ledger accounting, withdrawal authorization policies, multi-party threshold signing (MPC/FROST), order-book matching and fee settlement, blockchain reorg finality tracking, and tamper-evident audit logging. Historically, high-impact exchange and custody failures arise not from breaking standardized elliptic-curve assumptions, but from **boundary mismatches** between these layers—such as permissive signature-verification wrappers accepting malleable encodings, threshold-signing nonce reuse under retries, check-then-act time-of-check-to-time-of-use (TOCTOU) quota races, floating-point or fixed-point dust leaks, ambiguous serialization digests between policy and MPC signers, or shallow chain-reorganization double-credits.

To study these failure modes rigorously and defensively without touching production systems, **GC-EXCHANGE** implements a **100% Python-free, exchange-realistic synthetic security laboratory** modeled directly on the systems-programming languages used in production trading and custody stacks:

- **Core Laboratory (`lab/`):** An 8-crate Rust Cargo workspace (`edition = "2021"`, `unsafe_code = "forbid"`, `clippy::all = "warn"`) built on `axum`, `tokio`, `sqlx` (PostgreSQL 16), `redis-rs` (Redis 7 Streams), `ed25519-dalek`, `k256`, Zcash Foundation `frost-ed25519` and `frost-secp256k1` (RFC 9591), `wycheproof`, and `proptest`.
- **Differential & Multi-Language Targets (`cryptography/`, `trading/`):** A C11 OpenSSL 3 differential cryptography harness (`cryptography/c-openssl-harness/`) and a C++17 integer-tick matching-engine target (`trading/cpp-matching-engine/`), both compiled with `-Wall -Wextra -Werror -fsanitize=address,undefined` via CMake/CTest.

This paper formalizes eight end-to-end security invariants (`INV-01` through `INV-08`) spanning ten research hypotheses (`H-001` through `H-010`), documents the adversarial test harnesses and differential findings observed in the v0.1 vertical slice, and establishes a deterministic reproducibility contract for continuous regression verification.

---

## 2. System Architecture & Trust Boundaries

### 2.1 End-to-End Vertical Slice Architecture

The GC Exchange Laboratory models the complete lifecycle of synthetic assets (`SYN_BTC`, `SYN_USD`) from authenticated HTTP ingress through matching, ledger posting, custody policy gating, `2-of-3` FROST threshold signing, chain-reorg deposit finality, and SHA-256 hash-chained auditing:

```text
+---------------------------------------------------------------------------------------+
|              GC Exchange Laboratory v0.1 (Loopback-Only / 127.0.0.1)                  |
|                                                                                       |
|  Synthetic Client / Adversarial Harness                                               |
|         │  (1) Ed25519 Signed HTTP Request + Key Scope + Timestamp + Nonce            |
|         ▼                                                                             |
|  [exchange-api: ApiAuthGuard & Router] ───────────(GCEX-10)───────────┐               |
|         │  (H-007: Read / Trade / Withdraw Scopes)                    │               |
|         ├────────────────────────────────────┐                        ▼               |
|         ▼                                    ▼             [InMemoryAuditBus /        |
|  [ledger: InMemoryLedger /            [signing-policy]      RedisAuditBus (XADD)]     |
|   PostgresLedger (sqlx)]               - Allowlist          - GCEX-V1-AUDIT-CHAIN     |
|   - i128 atomic units (zero float)     - Rolling velocity   - seq + prev_hash         |
|   - ORDER BY account_id FOR UPDATE     - m-of-n quorum      - correlation_id          |
|   - SHA-256 idempotency_keys           - GCEX-V1-WITHDRAWAL-INTENT (H-009)            |
|         ▲                                    │                                        |
|         │                                    ▼                                        |
|         │                             [crypto-harness: FROST 2-of-3]                  |
|         │                              - frost-ed25519 & frost-secp256k1              |
|         │                              - Consume-on-sign nonces (H-002)               |
|         │                              - Commitment check & abort (H-003)             |
|         │                              - Wycheproof + OpenSSL 3 diff (H-001)          |
|         │                                                                             |
|  [matching-engine (H-006)] ───────► Base/Quote Atomic Settlement                      |
|   - BTreeMap/VecDeque FIFO         - Pre-validated 2-ledger posting                   |
|   - SelfTradePolicy                - Zero dust leakage (fee_bps / 10_000)             |
|                                                                                       |
|  [chain-finality: FinalityTracker (H-008)]                                            |
|   - (txid, vout, block_hash) state machine                                            |
|   - PendingConfirmation -> Finalized | QuarantinedOnReorg                             |
+---------------------------------------------------------------------------------------+
```

### 2.2 Trust Boundaries & Adversary Model

In accordance with [`research/THREAT_MODELS.md`](../research/THREAT_MODELS.md), the architecture partitions security responsibilities across explicit trust boundaries:

| Boundary ID | Interface / Components | Untrusted / Threatened Input | Core Security Responsibility |
| :--- | :--- | :--- | :--- |
| **`TB-01`** | Wire Bytes -> Primitive Verifiers (`crypto-harness`, `c-openssl-harness`) | Malformed DER, high-$S$ ECDSA twins, non-canonical Ed25519 scalars, small-order curve points | Deterministic rejection of non-canonical/malleable encodings (`verify_strict`, BIP-62 low-$S$) without panics or UB. |
| **`TB-02`** | Untrusted Coordinator <-> FROST Participants (`FrostCustodyCluster`, `FrostSecp256k1Cluster`) | Replayed `SessionId`, substituted Round-1 commitments, corrupted Round-2 `SignatureShare`, $< t$ signers | Single-use consume-on-sign nonces, local commitment verification, and identifiable abort against $< t$ Byzantine signers. |
| **`TB-03`** | API Caller -> `exchange-api` (`ApiAuthGuard`) | Cross-endpoint/cross-method replay, reordered query strings, skewed timestamps, low-scope keys | Canonical `GCEX-V1-HTTP-AUTH` Ed25519 verification, `±30_000` ms skew window, bounded replay cache, and RBAC scopes. |
| **`TB-04`** | `exchange-api` / Approvers -> `SigningPolicyEngine` -> MPC | Concurrent velocity-cap races, duplicate/unauthorized votes, delimiter-injected intent fields | Atomic quota reservation, distinct $m$-of-$n$ quorum state machine, and injective `GCEX-V1-WITHDRAWAL-INTENT` digest binding. |
| **`TB-05`** | Concurrent Workers -> `InMemoryLedger` / `PostgresLedger` | Cyclic row-lock orderings, overdraft races, idempotency payload substitution, `i64`/`i128` overflow | Zero-sum postings ($\sum = 0$), non-negative `UserLiability`/`Escrow`, sorted `ORDER BY account_id FOR UPDATE`, and SHA-256 idempotency. |
| **`TB-06`** | Order Flow -> `MatchingEngine` -> Base/Quote Ledgers | Partial-fill rounding drift, self-trading, insufficient settlement balance mid-match | Staged order-book atomicity, integer `(quote_atomic * fee_bps) / 10_000` math, and zero-dust dual-ledger pre-validation. |
| **`TB-07`** | Simulated Blocks -> `FinalityTracker` -> `InMemoryLedger` & Audit Bus | Shallow chain reorgs, duplicate block/deposit notifications, deep reorg attempts, log tampering | `(txid, vout, block_hash)` quarantine on reorg, `(txid, vout)` finality deduplication, and `GCEX-V1-AUDIT-CHAIN` continuity. |

---

## 3. Formal Invariant Catalog (`INV-01`..`INV-08` Mapped to `H-001`..`H-010`)

The laboratory translates the ten research hypotheses from [`research/TAXONOMY_AND_BACKLOG.md`](../research/TAXONOMY_AND_BACKLOG.md) into eight formally stated invariants enforced across Rust types, SQL schema constraints, and C/C++ differential targets:

| Invariant ID | Mapped Hypothesis & Domain | Formal Statement | Primary Enforcement Mechanisms |
| :--- | :--- | :--- | :--- |
| **`INV-01`** | **`H-001`** (`GCEX-01`) | **Strict Cryptographic Canonicality & Non-Malleability:** Every valid Wycheproof Ed25519 and ECDSA/secp256k1 vector verifies, while every non-canonical scalar ($S \ge \ell$), small-order torsion point, non-strict ASN.1 DER encoding, or high-$S$ malleable twin ($s > \lfloor n/2 \rfloor$) is deterministically rejected without panics or memory errors. | `ed25519_dalek::VerifyingKey::verify_strict`, `k256::ecdsa::VerifyingKey::verify`, `verify_secp256k1_bip62_low_s` in C11 OpenSSL 3 harness, `unsafe_code = "forbid"` in `lab/Cargo.toml`. |
| **`INV-02`** | **`H-002`**, **`H-003`** (`GCEX-02`) | **Single-Use Threshold Nonces, Commitment Binding & Identifiable Abort:** Each participant's Round-1 nonce pair $(d_i, e_i)$ is consumed atomically **before** package validation or Round-2 share computation; every signer verifies its exact Round-1 commitment inside `SigningPackage`; and any corrupted `SignatureShare` or $< t$ signer set is rejected at aggregation. | `FrostCustodyCluster` (`frost-ed25519`) & `FrostSecp256k1Cluster` (`frost-secp256k1`): `active_nonces.remove` + `consumed_sessions.insert` before `round2::sign`, `DuplicateSessionId`, `CommitmentMismatch`, `SubThreshold`. |
| **`INV-03`** | **`H-004`** (`GCEX-03`) | **Atomic Policy Admission, Quorum Governance & Replay Protection:** Under arbitrary concurrency, admitted withdrawal volume within `[t - W, t]` never exceeds `velocity_cap_atomic`; `intent_id` and `(account_id, nonce)` are globally unique; destinations belong to `allowed_destinations`; and `IntentStatus` transitions strictly `Pending -> Approved -> Signed` only after `min_approvals` distinct authorized approvers vote. | `SigningPolicyEngine::{submit_intent, approve_intent, sign_approved_intent}`, PostgreSQL `withdrawal_intents` constraints (`CHECK (amount_atomic > 0)`, `UNIQUE (account_id, nonce)`). |
| **`INV-04`** | **`H-009`** (`GCEX-03`) | **Injective Domain-Separated Intent-to-Signature Bijection:** Serialization $\text{Enc}(\text{intent}) \to \text{SHA-256}$ is injective across all variable-length string fields, preventing field-delimiter injection collisions, and every custody signature verifies against $\text{SHA-256}(\text{Enc}(\text{intent}))$ for session `intent-{intent_id}`. | `WithdrawalIntent::canonical_bytes()` prefixed with `GCEX-V1-WITHDRAWAL-INTENT`, `u32` big-endian lengths for strings, `i128`/`u64` big-endian integers; replicated identically in C11 `encode_withdrawal_intent`. |
| **`INV-05`** | **`H-005`** (`GCEX-05`) | **Double-Entry Conservation, Non-Negativity & Hash-Verified Idempotency:** For every committed state, $\sum \text{accounts.balance\_atomic} = 0$ and $\sum \text{postings.amount\_atomic} = 0$; every `UserLiability` and `Escrow` balance satisfies $\text{balance\_atomic} \ge 0$; multi-account updates lock in canonical `account_id` order; and replaying an `idempotency_key` with matching `payload_hash` is a no-op while differing `payload_hash` fails with `IdempotencyConflict`. | `validate_postings_shape`, `checked_add`, `BTreeMap` delta aggregation, `SELECT ... ORDER BY account_id FOR UPDATE`, `CHECK (kind = 'SystemOmnibus' OR balance_atomic >= 0)`, `compute_postings_hash`. |
| **`INV-06`** | **`H-006`** (`GCEX-04`) | **Integer-Tick Price-Time Priority & Zero-Dust Settlement Conservation:** Matching executes strictly in best-price then FIFO `seq` order, enforces `SelfTradePolicy`, computes exact integer taker fees `floor(quote_atomic * fee_bps / 10_000)` in `i128` (`__int128` in C++), rejects errors atomically on a staged book copy, and yields zero dust leakage across maker, taker, and `sys_fee_QUOTE` accounts. | `OrderBook::submit_order_with_policy`, `MatchingEngine::submit_order_with_policy`, `precheck_batch_ledger`, `compute_dust_leaked_atomic`, and C++17 `gcex_matching_engine`. |
| **`INV-07`** | **`H-007`** (`GCEX-06`) | **Canonical Scoped Request Authentication & Bounded Nonce Replay Defense:** Every authenticated endpoint requires a valid Ed25519 signature (`verify_strict`) over `GCEX-V1-HTTP-AUTH\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}` within `±30_000` ms, commits `(key_id, nonce)` to a bounded replay cache only after signature verification, and enforces `ApiScope::{Read, Trade, Withdraw}`. | `ApiAuthGuard::verify_http_request_at`, `canonicalize_query`, `ReplayCache` (`100_000` max entries), `require_scope_middleware` (`401` vs `403`). |
| **`INV-08`** | **`H-008`**, **`H-010`** (`GCEX-07`, `GCEX-10`) | **Reorg-Safe Deposit Finality & Tamper-Evident Audit Continuity:** Unfinalized deposits on orphaned forks transition to `QuarantinedOnReorg` without crediting user balances; finalized deposits credit at most once per `(txid, vout)` and `(txid, vout, block_hash)`; reorgs reaching `finalized_height` fail with `DeepReorgRejected`; and every state transition appends a monotonic, correlation-ID-linked `GCEX-V1-AUDIT-CHAIN` SHA-256 record. | `FinalityTracker::{apply_block, apply_fork_chain, notify_deposit}`, `InMemoryAuditBus`, `RedisAuditBus` (`XADD`), and `verify_audit_chain`. |

---

## 4. Empirical Verification & Differential Findings

All workspace verification suites in `lab/` were executed directly via `cargo test --workspace` and deterministic seeded execution via `evidence-reporter --output-dir ../reports --seed 20261214` (captured in [`reports/gcex-001-evidence.json`](../reports/gcex-001-evidence.json) and [`reports/gcex-001-evidence.md`](../reports/gcex-001-evidence.md)). Across the 8-crate Rust workspace, **`40` unit and integration tests passed with `0` failures**, with **`1` live-infrastructure test (`ledger::tests::live_postgres_and_redis_integration`) marked `#[ignore]`** for execution against the Docker Compose PostgreSQL 16 + Redis 7 stack.

### 4.1 Cryptographic Primitive & Differential Malleability Findings (`H-001`)

1. **Wycheproof Ed25519 (`wycheproof-ed25519-strict`):**
   - Evaluated **`150`** Wycheproof Ed25519 test vectors against `ed25519_dalek::VerifyingKey::verify_strict`.
   - Observed **`88` valid vectors passed**, **`62` invalid vectors rejected**, `0` acceptable vectors, and **`0` failures** (`wycheproof_ed25519_all_vectors_pass`).
2. **Wycheproof ECDSA secp256k1 (`wycheproof-ecdsa-secp256k1-sha256`):**
   - Evaluated **`463`** Wycheproof ECDSA secp256k1 SHA-256 DER vectors against `k256::ecdsa::VerifyingKey::verify`.
   - Observed **`164` valid vectors passed**, **`299` invalid vectors rejected**, `0` acceptable vectors, and **`0` failures** (`wycheproof_ecdsa_secp256k1_all_vectors_pass`).
3. **Differential High-$S$ Malleability Finding (`k256` vs. Generic ECDSA / OpenSSL 3):**
   - Standard ECDSA mathematical definitions (and Wycheproof's generic `EcdsaSecp256k1Sha256` corpus) classify high-$S$ signatures $(r, s)$ with $s > \lfloor n/2 \rfloor$ as `Valid`.
   - In Rust, `k256::ecdsa::VerifyingKey::verify` enforces **BIP-62 low-$S$ canonicality by default** and rejects high-$S$ malleable signatures unless explicitly passed through `sig.normalize_s()`—a behavior directly asserted by `k256_strict_mode_rejects_high_s_malleable_wycheproof_vector`.
   - In C11 ([`cryptography/c-openssl-harness/src/openssl_differential.c`](../cryptography/c-openssl-harness/src/openssl_differential.c)), `test_secp256k1_high_s_differential` constructs the algebraic twin $(r, n - s)$ via `EC_GROUP_get_order` and `BN_mod_sub` and demonstrates that **OpenSSL 3's default `EVP_DigestVerify` accepts both the low-$S$ and high-$S$ DER twins**. Without an explicit guard (`verify_secp256k1_bip62_low_s` checking canonical `d2i_ECDSA_SIG`/`i2d_ECDSA_SIG` round-trip and $0 < s \le \lfloor n/2 \rfloor$), a C/OpenSSL verification boundary paired with a `k256` Rust custody boundary exhibits parser/malleability divergence—a classic `GCEX-01` receipt-hash malleability vector.

### 4.2 Threshold Signing Invariants: FROST `2-of-3` on Ed25519 & secp256k1 (`H-002`, `H-003`)

Both `FrostCustodyCluster` (`frost-ed25519` 2.1) and `FrostSecp256k1Cluster` (`frost-secp256k1` 2.2) implement synthetic `2-of-3` DKG (`dkg::part1`/`part2`/`part3` with group-verifying-key agreement checks) and enforce identical state-machine protections:

- **Consume-on-Sign Single-Use Nonces (`H-002`):** `round2_sign_participant` removes `(nonces, expected_comm)` from `active_nonces` and permanently inserts `session_id` into `consumed_sessions` *before* checking `SigningPackage` commitments or computing `round2::sign`. Attempting to sign `message-B` after `message-A` with the same commitment set fails with `FrostError::NonceAlreadyConsumedOrMissing`, and re-entering Round 1 with a retired `SessionId` fails with `FrostError::DuplicateSessionId`.
- **Commitment Substitution & Identifiable Abort (`H-003`):** Replacing participant 0's commitment with a commitment from an alternate session (`sess-other-3b`) fails local verification prior to share generation. Flipping a single bit (`raw[0] ^= 0x01`) in a Round-2 `SignatureShare` is caught either by `SignatureShare::deserialize` or `frost::aggregate` identifiable abort, and attempting `round1_commit` with `1-of-3` signers fails with `FrostError::SubThreshold { provided: 1, required: 2 }`.
- **Verified Coverage:** All `7` tests in `crypto-harness` pass (`wycheproof_ed25519_all_vectors_pass`, `wycheproof_ecdsa_secp256k1_all_vectors_pass`, `k256_strict_mode_rejects_high_s_malleable_wycheproof_vector`, plus positive/negative and duplicate-session suites for both `frost_signer` and `frost_secp256k1_signer`), and `frost_security_suite` reports all 6 boolean checks `true` for seed `20261214`.

### 4.3 Concurrent Stress & Seeded Ledger/Policy Verification (`H-004`, `H-005`, `H-009`, `H-010`)

1. **24-Task `tokio::sync::Barrier` Ledger Concurrency (`H-005`):**
   - `h005_concurrent_ledger_conservation_idempotency_and_audit_chain` ([`lab/crates/invariant-checker/tests/concurrent_stress.rs`](../lab/crates/invariant-checker/tests/concurrent_stress.rs)) synchronizes **`24` concurrent Tokio tasks** behind an `Arc<Barrier>` across `4` worker threads.
   - Each task executes a unique deposit, an identical idempotent replay (asserting identical `entry_id`), a conflicting payload replay with `+1` atomic unit (asserting `24` `LedgerError::IdempotencyConflict` rejections), races across `4` shared replay keys (asserting all `24` tasks observe the exact same `entry_id` per shared key), `5` rounds of interleaved transfers, and a deliberate `1_000_000_000`-unit overdraft (asserting `LedgerError::InsufficientBalance`).
   - Post-barrier checks confirm `total_balance_sum == 0`, `total_postings_sum == 0`, zero negative user balances, exact omnibus supply conservation, and an unbroken SHA-256 `InMemoryAuditBus` chain.
2. **24-Task `tokio::sync::Barrier` Policy & FROST Binding Concurrency (`H-004`):**
   - `h004_concurrent_velocity_cap_replay_rejection_and_frost_binding` launches **`24` concurrent tasks** each requesting `10_000` atomic units (`240_000` aggregate demand) against `velocity_cap_atomic = 50_000`, plus immediate duplicate replays and a shared `1`-unit replay probe (`wd-shared-replay`). Total accepted volume remains strictly `> 0` and `<= 50_000`.
   - Each accepted intent is subjected to two barrier-synchronized approval waves: **Wave 2a** (`8` concurrent `ops_alice` votes + `1` `rogue_mallory` vote -> strictly `1` `Pending`, `7` `DuplicateApproval`, and `1` `UnauthorizedApprover`) and **Wave 2b** (`sec_bob`, `sec_bob`, `risk_carol`, `ops_alice` -> strictly `1` transition to `IntentStatus::Approved` with `approvers.len() == 2`).
   - Every approved intent is then signed once by the `2-of-3` FROST cluster, verified against `intent.digest()`, and confirmed to reject a second signing attempt (`PolicyError::InvalidState { status: IntentStatus::Signed, .. }`).
3. **Canonical Digest Injectivity (`H-009`) & Seeded Simulation (`seed = 20261214`):**
   - `canonical_serialization_prevents_delimiter_collision` and `proptest_canonical_intent_bijection` prove injectivity across adjacent field splits (`("ab", "c")` vs. `("a", "bc")`) and arbitrary generated strings. Cross-language vector `wd-cross-001` (`user_alice`, `SYN_BTC`, `200000`, `syn_addr_vault_1`, `nonce = 1`) produces the identical `110`-byte canonical encoding and SHA-256 digest `771e8b30c9501be3f9b4920199d316bfcc9c13dbec1457c1813554d3835fd730` in both Rust and C11.
   - In the deterministic `200`-operation simulation (`seed = 20261214`, `reports/gcex-001-evidence.json`), `108` ledger entries across `6` accounts maintain `total_balance_sum = 0`, `total_postings_sum = 0`, `conservation_holds = true`, `non_negativity_holds = true`, `idempotency_verified = true`, `velocity_cap_enforced = true`, `frost_authorization_binding_verified = true`, and `audit_chain_valid = true` across `108` audit events.

### 4.4 Matching Engine, API Authentication & Chain Finality (`H-006`, `H-007`, `H-008`)

- **Integer-Tick Matching Engine (`H-006`, `lab/crates/matching-engine`):** All `11` unit and `proptest` suites pass, verifying FIFO price-time priority, partial fills, order cancellation, `SelfTradePolicy::{CancelResting, RejectTaker}`, overflow protection (`checked_mul` / `checked_add`), and atomic rejection without book or ledger mutation on `InsufficientBalance`. In the seeded evidence run (`seed = 20261214`, `fee_bps = 25`), **`134` orders** produced **`56` fills**, collecting **`2650` atomic fee units** with **`0` atomic units of dust leaked** (`price_time_priority_holds = true`, `conservation_holds = true`). A parallel C++17 implementation (`trading/cpp-matching-engine/`) mirrors these `i128` (`__int128`) checked arithmetic and staged-book invariants.
- **Scoped Ed25519 HTTP Authentication (`H-007`, `lab/crates/exchange-api/src/auth.rs`):** All `7` router tests (plus `2` loopback-only bind-address tests in `main.rs`) pass, verifying public `/health`, query-parameter sorting (`?b=2&a=1` matching signed `a=1&b=2`), rejection with `401 UNAUTHORIZED` on cross-endpoint/cross-method replay, tampered query/body, `±31_000` ms timestamp skew (outside `±30_000` ms), and duplicate `(key_id, nonce)` replay, plus `403 FORBIDDEN` on insufficient `ApiScope`. Note that `ReplayCache` is committed only *after* `verify_strict` succeeds, preventing unauthenticated callers from poisoning nonces for valid keys.
- **Shallow Reorg Deposit Finality (`H-008`, `lab/crates/chain-finality`):** All `4` unit and `proptest` suites pass. In the seeded evidence run (`seed = 20261214`, `FINALITY_CONFS = 6`), simulating **`22` blocks** and **`2` shallow reorgs** finalized **`12` deposits**, quarantined **`4` orphaned unfinalized deposits** (`DepositState::QuarantinedOnReorg`), and prevented **`2` duplicate credits**, while preserving ledger conservation and the SHA-256 audit chain. Deep reorgs targeting finalized heights are rejected with `ChainError::DeepReorgRejected`.

---

## 5. Reproducibility & Execution Contract

All verification steps are 100% Python-free and require zero external network egress once Cargo dependencies are fetched.

### 5.1 Rust Laboratory Workspace (`lab/`)

```bash
cd lab

# 1. Execute all 40 deterministic unit, Wycheproof, FROST, concurrent Barrier, and proptest suites
cargo test --workspace

# 2. Enforce strict compiler & lint policy (unsafe_code = "forbid", zero clippy warnings)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Regenerate deterministic JSON + Markdown evidence reports (seed 20261214)
cargo run -p evidence-reporter -- --output-dir ../reports --seed 20261214
```

### 5.2 Live PostgreSQL 16 & Redis 7 Integration Mode (`lab/`)

`lab/docker-compose.yml` binds PostgreSQL 16 (`127.0.0.1:54329`) and Redis 7 (`127.0.0.1:63799`) strictly to loopback using synthetic credentials:

```bash
cd lab
docker compose up -d
DATABASE_URL=postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab \
REDIS_URL=redis://127.0.0.1:63799/0 \
cargo test --workspace -- --ignored
```

### 5.3 C / C++ Differential & Matching Targets (CMake / CTest with ASan & UBSan)

```bash
# C11 OpenSSL 3 Differential Harness (macOS Homebrew OpenSSL 3; omit -DOPENSSL_ROOT_DIR on Linux)
cd cryptography/c-openssl-harness
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build
ctest --test-dir build --output-on-failure

# C++17 Integer-Tick Matching Engine Target
cd trading/cpp-matching-engine
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

---

## 6. Limitations, Ethics & Future Work

### 6.1 Current Scope Limitations

1. **In-Process Serialization vs. Distributed Faults:** While `PostgresLedger` implements SQL row-level `ORDER BY account_id FOR UPDATE` locking and `RedisAuditBus` publishes to Redis Streams (`XADD`), the `24`-task concurrent stress tests and `SigningPolicyEngine` currently exercise in-memory `Mutex`-guarded state. Distributed transaction aborts, connection-pool exhaustion, and Redis consumer crash-recovery remain to be fault-injected in live Docker Compose chaos suites.
2. **Database Integer Width Parity:** Rust ledger and matching-engine components use `i128` atomic units, whereas PostgreSQL's `0001_init.sql` schema stores `BIGINT` (`i64`) checked via `i64::try_from` in `PostgresLedger::post_entry`. Systems modeling assets requiring > 63-bit signed precision must migrate SQL columns to `NUMERIC(39, 0)`.
3. **Single-Process Threshold Simulation & Absence of Continuous Fuzzing / Formal Proofs:** `FrostCustodyCluster` and `FrostSecp256k1Cluster` simulate all 3 participants in-process without adversarial network transport partitions. Additionally, v0.1 relies on `proptest` and deterministic simulation rather than `cargo-fuzz`/libFuzzer coverage-guided fuzzing or mechanized model checking (Kani / TLA+).
4. **Live `PostgresLedger` Execution Status:** In this standalone workspace run, the `#[ignore]`d `live_postgres_and_redis_integration` test was not executed against live Docker containers.

### 6.2 Ethical Guardrails & Continuation Roadmap

Per [`SECURITY.md`](../SECURITY.md) and [`GOVERNANCE.md`](../GOVERNANCE.md), GC-EXCHANGE operates strictly as a defensive research laboratory. All external open-source audits or authorized VDP/bug-bounty investigations conducted in subsequent phases must isolate non-public findings inside gitignored `findings-private/` and follow responsible disclosure via [`reports/VULNERABILITY_REPORT_TEMPLATE.md`](../reports/VULNERABILITY_REPORT_TEMPLATE.md).

The Phase 5–7 continuation plan—covering continuous `cargo-fuzz`/libFuzzer fuzzing, live PostgreSQL/Redis chaos fault injection, a JVM/Java `jqwik` order-book target, Kani/TLA+ formal models, and authorized open-source custody audits—is detailed in [`docs/DAYS_91_180_ROADMAP.md`](../docs/DAYS_91_180_ROADMAP.md).
