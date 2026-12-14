# Sprint Plan: GCEX-001 — Isolated Exchange Laboratory v0.1 Vertical Slice

**Sprint ID:** `GCEX-001`  
**Target Milestone:** GC Exchange Laboratory v0.1  
**Stack:** 100% Python-free, Rust-first (`Cargo` workspace, `axum`, `tokio`, `sqlx` + PostgreSQL 16, `redis-rs` + Redis Streams, Zcash Foundation `frost-ed25519`/`frost-secp256k1`, `wycheproof`, `proptest`, `cargo test`, Docker Compose).

---

## 1. Sprint Objective
Build an end-to-end, fully isolated, synthetic vertical slice connecting all five foundational pillars of the GC Exchange Laboratory:
1. **Cryptographic Test Harness** (`GCEX-01` / `GCEX-02`)
2. **Synthetic Signing-Authorization Model** (`GCEX-02` / `GCEX-03`)
3. **Double-Entry Ledger Model** (`GCEX-05`)
4. **Automated Security-Invariant Checker** (`GCEX-01`..`05`)
5. **Reproducible Evidence & Reporting** (`GCEX-10`)

---

## 2. Workstreams & Tasks

### Workstream A — Workspace & Infrastructure Bootstrap
- Initialize `lab/Cargo.toml` workspace with pinned dependencies and strict compiler lints (`clippy::all`, `forbid(unsafe_code)` in core Rust crates).
- Create `lab/docker-compose.yml` running isolated, localhost-only PostgreSQL 16 and Redis 7 (Streams) with synthetic credentials and healthchecks.

### Workstream B — Cryptographic Test Harness (`crates/crypto-harness`)
- Integrate Wycheproof test vectors for Ed25519 and ECDSA/secp256k1 (valid + invalid/malleable signatures).
- Integrate reviewed Zcash Foundation FROST crates (`frost-ed25519` and/or `frost-secp256k1`) for synthetic `t-of-n` (e.g., 2-of-3) DKG and signing.
- Implement negative security tests:
  - Nonce reuse detection / prevention (`H-002`).
  - Commitment-set tampering & corrupted partial signature detection (`H-003`).
  - Sub-threshold (`< t`) signing rejection.

### Workstream C — Synthetic Signing-Authorization Model (`crates/signing-policy`)
- Define canonical, domain-separated `WithdrawalIntent` serialization (`intent_id`, `account_id`, `asset`, `amount_atomic: i128`, `destination`, `nonce`).
- Enforce synthetic custody rules: destination allowlist, per-window velocity cap, and `m-of-n` approver quorum before invoking FROST signing.
- Prevent replay and concurrent quota-bypass races (`H-004`).

### Workstream D — Double-Entry Ledger Model (`crates/ledger` + `crates/exchange-api`)
- Implement PostgreSQL schema migrations (`accounts`, `journal_entries`, `postings`, `idempotency_keys`, `withdrawal_intents`).
- Enforce atomic double-entry transfers (`i128` atomic units, zero floating point), deterministic row-locking order, non-negative user balances, and idempotency (`H-005`).
- Expose minimal `axum` API endpoints for synthetic deposit, internal transfer, withdrawal request, and approval, publishing audit events to Redis Streams.

### Workstream E — Automated Security-Invariant Checker & Evidence Reporter (`crates/invariant-checker`, `crates/evidence-reporter`)
- Implement `proptest` state-machine and concurrent stress tests asserting:
  1. Conservation of value ($\sum \text{debits} = \sum \text{credits}$).
  2. Non-negative user balances.
  3. Idempotency under duplicate requests.
  4. 1-to-1 binding between approved ledger intents and valid FROST signatures.
  5. Audit-stream completeness for every state transition.
- Generate deterministic JSON + Markdown evidence reports with git SHA, timestamp, test counts, and `proptest` seeds.

---

## 3. Acceptance Criteria (All 8 Required to Close GCEX-001)

1. **Zero Python Dependency**: The entire `lab/` build, test, invariant-check, and evidence-reporting pipeline runs without Python (Rust toolchain + Docker Compose only).
2. **Strict Synthetic Isolation**: Zero real funds, zero live keys, zero external RPC/exchange connections; all containers bind to `127.0.0.1` only.
3. **Wycheproof Harness Green**: 100% of configured Ed25519 and secp256k1 Wycheproof vectors pass expected accept/reject outcomes via `cargo test`.
4. **FROST Invariants Verified**: Synthetic `2-of-3` FROST DKG + signing succeeds, and negative tests prove nonce-reuse rejection, tampered-share detection, and sub-threshold failure.
5. **Double-Entry Conservation Holds**: `proptest` + concurrent PostgreSQL transaction tests confirm $\sum \text{debits} = \sum \text{credits}$, no negative user balances, and idempotent replay handling.
6. **Authorization-to-Signing Binding**: Every synthetic FROST signature is cryptographically bound to a policy-approved, allowlisted, non-replayed ledger withdrawal intent.
7. **Audit Stream Continuity**: Every ledger posting, policy decision, and signing event is recorded in Redis Streams with a matching correlation ID and verified by the invariant checker.
8. **Reproducible Evidence Bundle**: Running the single documented verification command produces a deterministic JSON + Markdown report in `reports/` including commit hash and test seeds.
