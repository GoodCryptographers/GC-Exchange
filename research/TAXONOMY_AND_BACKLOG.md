# GC-EXCHANGE Research Taxonomy & Initial Hypothesis Backlog

## 1. Ten-Domain Security Taxonomy

| ID | Domain | Priority | Core Threat Surface & Invariants |
| :--- | :--- | :--- | :--- |
| **GCEX-01** | Cryptographic Primitives & Implementation Security | **Critical** | Signature malleability, invalid-curve / small-subgroup points, biased nonces, padding/parsing flaws, timing side-channels in Ed25519, secp256k1, and AEAD primitives. |
| **GCEX-02** | MPC & Threshold Signing | **Critical** | Nonce reuse across signing rounds, commitment-set substitution, rogue-key attacks in DKG, abort/identifiable-abort handling, share-refresh desynchronization (starting with FROST / RFC 9591). |
| **GCEX-03** | Wallet & Custody Infrastructure Security | **Critical** | Policy-engine bypass, quorum-approval replay, address-whitelist TOCTOU, hot/warm/cold tier boundary violations, withdrawal batching manipulation. |
| **GCEX-04** | Trading-Engine & Matching-Engine Integrity | **Critical** | Price-time priority violations, integer overflow/underflow in fixed-point math, self-trade prevention bypass, cancel/fill race conditions, deterministic replay divergence. |
| **GCEX-05** | Double-Entry Ledger & Financial Consistency | **High** | Violation of conservation of value ($\sum \text{debits} = \sum \text{credits}$), negative available balances under concurrency, idempotency-key collisions, phantom fills or double-credited withdrawals. |
| **GCEX-06** | Exchange APIs, Authentication & Authorization | **High** | HMAC/Ed25519 request-signature replay, timestamp-window skew, scope escalation between read/trade/withdraw keys, rate-limit bypass, sub-account isolation failures. |
| **GCEX-07** | Blockchain Integration & Finality | **High** | Chain-reorg double-crediting, memo/tag parsing ambiguity, unconfirmed RBF/mempool spoofing, smart-contract deposit event spoofing, fee-bumping nonce collisions. |
| **GCEX-08** | Key Lifecycle & Secrets Management | **High** | Weak entropy in key generation, unzeroized key material in memory, HSM/KMS policy drift, backup/recovery share leakage, rotation window dual-validity bugs. |
| **GCEX-09** | Infrastructure & Software Supply Chain | **Medium** | Compromised Cargo/CMake/Gradle dependencies, non-reproducible builds, container escape, CI/CD signing-key exposure, lateral movement between trading and custody networks. |
| **GCEX-10** | Monitoring, Audit & Tamper-Evident Logging | **Medium** | Silent ledger-to-chain reconciliation drift, log truncation/tampering, missing correlation IDs across signing and ledger events, alert-fatigue blind spots. |

---

## 2. Public Research Candidates (Open-Source & Authorized Scope)

> **Disclaimer:** Listing a project or protocol below indicates **public open-source code or published specification study only**. It does **not** imply any known vulnerability, nor does it authorize testing any live production service. Any live-system research requires explicit authorization or an active bug-bounty/VDP scope.

| Candidate | Category | Language / Stack | Primary GCEX Domains |
| :--- | :--- | :--- | :--- |
| **Zcash Foundation FROST (`frost-ed25519`, `frost-secp256k1`)** | Threshold Schnorr (RFC 9591) | Rust | GCEX-01, GCEX-02 |
| **Project Wycheproof Test Vectors** | Cryptographic edge-case corpus | JSON / Rust harness | GCEX-01 |
| **`bitcoin-core/secp256k1` (`libsecp256k1`)** | Elliptic-curve signing & verification | C | GCEX-01, GCEX-03 |
| **OpenSSL / BoringSSL** | Core TLS & cryptographic primitives | C / C++ | GCEX-01, GCEX-08 |
| **LMAX Disruptor / JVM Matching-Engine Patterns** | High-throughput order processing | Java | GCEX-04, GCEX-05 |
| **Open-source Rust/C++ Order-Book & Custody Reference Specs** | Matching & double-entry accounting | Rust / C++ | GCEX-03, GCEX-04, GCEX-05 |

---

## 3. Initial Hypothesis Backlog (Prioritized for Days 1–60)

| Hypothesis ID | Domain | Hypothesis Statement | Target Invariant | Verification Method (Python-Free) | Priority |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **H-001** | GCEX-01 | Non-canonical Ed25519/secp256k1 signatures or malformed encodings can bypass naive verification wrappers if strict-verification flags are omitted. | Every invalid/malleable Wycheproof vector is rejected deterministically; valid vectors pass. | Rust Wycheproof harness (`cargo test`) + C `libsecp256k1` FFI differential check. | **P0** |
| **H-002** | GCEX-02 | Reusing a FROST Round-1 signing nonce across two distinct messages or commitment sets allows secret-share recovery or breaks unforgeability. | State machine enforces single-use nonces (consume-on-sign / zeroize-on-drop) and rejects duplicate commitment sets. | Rust `frost-ed25519` / `frost-secp256k1` state-machine test + `proptest` interleaving. | **P0** |
| **H-003** | GCEX-02 | Coordinator substitution of participant commitments between Round 1 and Round 2 causes invalid aggregation or silent signer misattribution if binding factors are mishandled. | Identifiable abort detects any tampered commitment or partial signature share; threshold `< t` never produces a valid signature. | Rust FROST adversarial-coordinator harness (`cargo test` + `proptest`). | **P0** |
| **H-004** | GCEX-03 | Concurrent withdrawal requests sharing a policy quota can bypass per-window velocity limits or quorum rules via check-then-act TOCTOU races. | Signing authorization enforces atomic policy evaluation + replay-protected request digest bound to destination, amount, asset, and nonce. | Rust `axum` + PostgreSQL (`sqlx`) concurrent stress test + `proptest` state-machine. | **P0** |
| **H-005** | GCEX-05 | Concurrent order fills, cancels, and withdrawals can violate conservation of value or produce negative balances when isolation levels or row-locking orders are inconsistent. | For every committed transaction: $\sum \text{debits} = \sum \text{credits}$, no user account drops below `0`, and duplicate idempotency keys are no-ops. | PostgreSQL `sqlx` transactional suite + Rust `proptest` concurrent scheduler. | **P0** |
| **H-006** | GCEX-04 | Fixed-point rounding discrepancies or integer overflow in partial fills can leak dust value between maker, taker, and fee accounts. | Total asset conservation across maker + taker + fee ledger accounts holds to the smallest atomic unit (`i128` / integer ticks). | Rust/C++ matching-engine property tests (`proptest` / GoogleTest). | **P1** |
| **H-007** | GCEX-06 | API signature verification that omits HTTP method, canonical query ordering, or replay nonce allows cross-endpoint request replay. | Every signed API request binds `(method, path, canonical_query, body_hash, timestamp, nonce)` and rejects replays within and beyond the window. | Rust `axum` integration test suite (`cargo test`). | **P1** |
| **H-008** | GCEX-07 | Simulated shallow chain reorganizations can cause double-crediting if deposit finality state transitions are not idempotent and block-hash-bound. | Deposit crediting is idempotent per `(txid, vout, block_hash)` and reverses or quarantines cleanly on reorg before finality threshold. | Synthetic reorg simulator in Rust + Redis Streams replay tests. | **P1** |
| **H-009** | GCEX-03 | Withdrawal-intent digest signed by MPC differs from the ledger-approved intent when canonical serialization is ambiguous (e.g., field-delimiter injection). | Domain-separated, length-prefixed canonical serialization guarantees a 1-to-1 bijection between ledger intent and MPC signing payload. | Rust differential serialization & fuzzing (`cargo-fuzz` / `proptest`). | **P1** |
| **H-010** | GCEX-10 | Unlinked audit logs between API, ledger, and MPC signer hide unauthorized or partial-failure signing attempts. | Every signing attempt, approval, rejection, and ledger posting emits an immutable, correlation-ID-linked, hash-chained audit record. | Rust invariant checker verifying end-to-end audit-chain integrity. | **P2** |
