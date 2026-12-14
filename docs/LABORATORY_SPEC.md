# GC-EXCHANGE Laboratory Specification (v0.1 Architecture)

## 1. Design Philosophy & Hard Safety Guarantees
The **GC Exchange Laboratory** (`lab/`) is a fully isolated, deterministic, synthetic security-research environment built to model the highest-risk components of a centralized cryptocurrency exchange and custody stack:
- **100% Synthetic Data**: Synthetic keypairs, synthetic threshold shares, synthetic user accounts, synthetic orders, and synthetic block events only.
- **Air-Gapped from Real Infrastructure**: No mainnet RPCs, no real exchange APIs, no real funds, no real credentials, and no customer PII.
- **Python-Free, Exchange-Realistic Stack**: Real production exchanges and custody systems are written in **C, C++, Java, and Rust**. Accordingly, GC-EXCHANGE avoids Python completely and uses a **Rust-first Cargo workspace** for the core lab, with optional **C/C++** and **Java** target modules where low-level or JVM-specific behavior is under study.

---

## 2. Technology Stack

| Layer | Technology | Rationale |
| :--- | :--- | :--- |
| **Core Workspace & Services** | **Rust** (Cargo workspace, Edition 2021/2024) | Memory-safe systems language with native FROST crates, zero-cost abstractions, and deterministic concurrency testing. |
| **HTTP / Internal APIs** | `axum` + `tokio` + `serde` | High-performance async Rust API server modeling exchange deposit/withdrawal and signing-authorization endpoints. |
| **MPC & Cryptography** | Zcash Foundation `frost-ed25519` / `frost-secp256k1`, `ed25519-dalek`, `k256`, `zeroize` | Peer-reviewed RFC 9591 FROST implementations; never invent custom production crypto. |
| **Cryptographic Test Corpus** | **Wycheproof** (`wycheproof` Rust crate + custom JSON vectors) | Industry-standard edge-case vectors for signature malleability, invalid curves, and malformed encodings. |
| **Double-Entry Ledger DB** | **PostgreSQL 16** via `sqlx` (compile-time checked SQL) | ACID transactions, `SERIALIZABLE` / row-level locking, and strict SQL check constraints for financial conservation. |
| **Event & Audit Stream** | **Redis Streams** via `redis` (`redis-rs`) | Ordered, replayable event bus linking API intents, ledger postings, and MPC signing requests. |
| **Property & Invariant Testing** | `proptest` + `cargo test` + optional `cargo-fuzz` | Shrinking counterexamples for concurrent ledger races, policy bypasses, and MPC state-machine violations. |
| **Optional C/C++ Targets** | CMake + Clang/GCC + GoogleTest / libFuzzer | Native matching-engine prototypes and C cryptographic library harnesses (`libsecp256k1`, OpenSSL/BoringSSL) via FFI or standalone binaries. |
| **Optional Java Targets** | Gradle / Maven + JUnit 5 + `jqwik` | JVM-based exchange/custody service or Disruptor-style matching-engine models. |
| **Orchestration & Evidence** | **Docker Compose** + Rust JSON/Markdown reporter | One-command reproducible local lab spin-up and machine-readable evidence bundles. |

---

## 3. Logical Architecture (v0.1 Vertical Slice)

```text
+-----------------------------------------------------------------------------+
|                    GC Exchange Laboratory (Docker Compose)                   |
|                                                                             |
|  +-----------------------+     +-----------------------------------------+  |
|  |  lab-api (Rust/axum)  |---->|  lab-ledger (Rust/sqlx + PostgreSQL)    |  |
|  |  - Synthetic accounts |     |  - Double-entry postings (i128 atomic)  |  |
|  |  - Withdrawal intents |     |  - Idempotency keys & lock ordering     |  |
|  +-----------+-----------+     +--------------------+--------------------+  |
|              |                                      |                       |
|              v                                      v                       |
|  +-----------------------+     +-----------------------------------------+  |
|  | Redis Streams (Bus)   |<--->|  lab-custody (Rust + FROST MPC)         |  |
|  | - Intent events       |     |  - Policy & quorum authorization engine |  |
|  | - Signing audit trail |     |  - frost-ed25519 / frost-secp256k1      |  |
|  +-----------------------+     |  - Single-use nonce state machine       |  |
|                                +--------------------+--------------------+  |
|                                                     |                       |
|  +--------------------------------------------------+--------------------+  |
|  |  lab-crypto-harness & lab-invariants (Rust: Wycheproof + proptest)    |  |
|  |  - Wycheproof vector runner + custom adversarial FROST tests          |  |
|  |  - Automated ledger, policy & audit-chain invariant checker           |  |
|  |  - Deterministic JSON + Markdown evidence report generator            |  |
|  +-----------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------+
```

---

## 4. Core Laboratory Crates (Planned `lab/` Cargo Workspace)

1. **`crates/crypto-harness`**:
   - Runs Wycheproof Ed25519 and ECDSA/secp256k1 test suites plus custom adversarial vectors.
   - Exercises `frost-ed25519` / `frost-secp256k1` DKG, Round-1 commitment generation, Round-2 partial signing, aggregation, and negative tests (nonce reuse, commitment substitution, sub-threshold signing, corrupted share detection).
2. **`crates/signing-policy`**:
   - Models synthetic custody authorization: multi-approver quorum, velocity limits, destination allowlists, replay-protected domain-separated intent digests.
   - Enforces atomic state transitions (`Pending -> Approved -> Signed -> BroadcastSimulated` or `Rejected`).
3. **`crates/ledger`**:
   - PostgreSQL-backed double-entry ledger using integer atomic units (`BIGINT`/`NUMERIC` mapped to `i128` in Rust — zero floating-point math).
   - Enforces balanced journal entries ($\sum \text{debits} = \sum \text{credits}$), non-negative user balances, strict idempotency keys, and deterministic account lock ordering to prevent deadlocks.
4. **`crates/exchange-api`**:
   - `axum` HTTP service exposing synthetic deposit, internal transfer, withdrawal-request, and approval endpoints backed by `ledger`, `signing-policy`, and Redis Streams.
5. **`crates/invariant-checker`**:
   - Automated verification engine using `proptest` + integration runners to check:
     - **Ledger Conservation**: Sum of all postings across all accounts equals zero at all times.
     - **Non-Negativity**: No user liability account ever goes negative under concurrent load.
     - **Authorization Binding**: Every FROST signature corresponds to an approved, non-replayed, policy-compliant ledger intent.
     - **Cryptographic Hygiene**: Zero nonce reuse; 100% pass rate on Wycheproof rejection/acceptance vectors.
     - **Audit Completeness**: Every state transition has a linked, tamper-evident audit entry in Redis Streams / PostgreSQL.
6. **`crates/evidence-reporter`**:
   - Emits timestamped, git-commit-tagged JSON and Markdown verification reports into `reports/` with exact RNG/`proptest` seeds for deterministic reproduction.

---

## 5. Optional Multi-Language Target Modules (`trading/`, `cryptography/`)
To mirror real-world exchange diversity without introducing Python:
- **C / C++ (`trading/cpp-matching-engine/` or `cryptography/c-secp256k1-harness/`)**: Built with CMake + Clang (`-fsanitize=address,undefined`), tested with GoogleTest / libFuzzer, and optionally cross-checked against Rust reference models via FFI.
- **Java (`trading/java-orderbook-target/`)**: Built with Gradle, tested with JUnit 5 + `jqwik` property-based testing to study JVM-based matching engines and custody services.

---

## 6. Reproducibility & Execution Contract
Every lab run must satisfy:
- `docker compose up -d` starts isolated PostgreSQL and Redis instances bound strictly to `127.0.0.1` with synthetic credentials.
- `cargo test --workspace` executes all unit, Wycheproof, FROST, ledger, and `proptest` suites deterministically.
- Failing `proptest` cases persist minimal shrinking seeds for regression tracking.
- Zero external network egress required after dependencies are fetched.
