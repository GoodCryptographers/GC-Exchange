# GC-EXCHANGE Handoff — Resume Durable Withdrawal and GCEX-001 Completion

**Date:** 2026-12-16  
**Branch:** `main`  
**Base commit:** `a5cf8f3` (`Add GCEX-08 key-lifecycle crate, evidence Section 6, and Programme v2.0 docx`)  
**Workspace:** `/Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange`  
**Primary goal:** Continue GC-EXCHANGE implementation without losing unrelated dirty work.

## 1. Mission

GC-EXCHANGE is a synthetic Rust exchange/custody research laboratory. The repository is not a production exchange or custody implementation.

Close GCEX-001 by making the remaining state transitions durable and verifyable:

1. Durable withdrawal request, escrow, approval quorum, FROST signing, and audit delivery.
2. Matching settlement through a single atomic ledger transaction.
3. Shared/durable API replay protection and automated outbox delivery.
4. Full reproducible evidence bundle covering all eight GCEX-001 acceptance criteria.

## 2. What has already been completed

### Durable API runtime

The exchange API now has an explicit runtime selector:

- Default: `GCEX_MODE=synthetic`
- Durable: `GCEX_MODE=durable`
- Loopback binding remains enforced.

Implementation:

- `lab/crates/exchange-api/src/main.rs`
- `lab/crates/exchange-api/src/lib.rs`
- `lab/crates/exchange-api/tests/durable_api_live.rs`

Durable routes currently cover:

- `/health`
- `/v1/accounts`
- `/v1/deposits`
- `/v1/transfers`
- `/v1/audit/relay`
- `/v1/ledger/invariants`
- Existing Testnet/health routes

Known verification:

- `cargo test --workspace` passed before the handoff.
- `cargo test -p exchange-api` passed.
- Live durable HTTP deposit test passed when Docker was running.
- Durable startup was verified with `GCEX_MODE=durable` and `/health` returned `durable-postgres-redis`.
- The live Docker daemon was not running during the latest handoff check.

### PostgreSQL and Redis integration

- PostgreSQL migration includes `accounts`, `journal_entries`, `postings`, `idempotency_keys`, `withdrawal_intents`, `withdrawal_approvals`, and `audit_outbox`.
- `PostgresLedger` contains atomic PostgreSQL posting logic.
- Ledger mutations and outbox events commit together.
- Redis outbox relay marks rows delivered only after Redis XADD succeeds.
- Redis publisher can recover the stream tail and verify the hash chain.

Relevant files:

- `lab/crates/ledger/migrations/0001_init.sql`
- `lab/crates/ledger/src/lib.rs`
- `lab/crates/ledger/tests/postgres_redis_chaos.rs`
- `lab/docker-compose.yml`

### Architecture decisions

- PostgreSQL is the intended ledger system of record.
- Audit delivery must use a transactional outbox.
- Public/persisted ledger and withdrawal amounts use signed 64-bit integer atomic units.
- The in-memory implementation remains a deterministic test/differential implementation.
- Testnet is separate from the synthetic GCEX-001 API.

Relevant documents:

- `docs/architecture/README.md`
- `docs/architecture/ADR-002-numeric-precision.md`
- `docs/architecture/ADR-001-authenticated-executable.md`
- `docs/architecture/ADR-003-testnet-adapter.md`
- `docs/LABORATORY_SPEC.md`
- `docs/SPRINT_GCEX_001.md`

## 3. Important partial implementation

A durable withdrawal implementation is already partly present below the HTTP API.

In `lab/crates/ledger/src/lib.rs`, `PostgresLedger` has:

- `submit_durable_withdrawal(...)`
- `approve_durable_withdrawal(...)`
- `sign_durable_withdrawal(...)`
- `append_audit_outbox(...)`

The PostgreSQL schema already has:

- `withdrawal_intents`
- `withdrawal_approvals`
- `escrow_entry_id`
- `signature_hex`
- `receipt_json`

However, the durable HTTP router does not yet expose withdrawal submission and approval routes. Its trade routes only include accounts, deposits, transfers, and manual audit relay.

Do not assume the withdrawal work is complete: the ledger methods exist, but they still need end-to-end API wiring, tests, and verification against policy/FROST semantics.

## 4. Known gaps and next work

### Priority 1: Complete durable withdrawal HTTP slice

Wire these routes into `build_durable_authenticated_router`:

- `POST /v1/withdrawals`
- `POST /v1/withdrawals/{intent_id}/approve`

Requirements:

1. Use `submit_durable_withdrawal(...)` for escrow plus intent persistence in one PostgreSQL transaction.
2. Use `approve_durable_withdrawal(...)` for persistent approver quorum.
3. Invoke FROST only after the intent reaches `Approved`.
4. Persist the signature and receipt with `sign_durable_withdrawal(...)`.
5. Commit withdrawal audit rows to `audit_outbox`, never append independently.
6. Reject unknown, unfunded, duplicate, replayed, sub-quorum, and already-signed intent states.
7. Preserve the i64 public amount contract and checked arithmetic.
8. Add a live HTTP integration test that proves intent, escrow, approvals, signature state, and audit rows survive process/DB restart scenarios.

The synthetic in-memory withdrawal routes and tests must remain intact.

### Priority 2: Automate outbox delivery

The current `/v1/audit/relay` route is a manual relay. Replace or supplement it with a Tokio background relay worker:

- Recover Redis stream tail on startup.
- Poll pending outbox rows.
- Publish ordered events.
- Mark delivery only after Redis success.
- Support multiple API replicas without duplicate Redis sequence/hash regressions.

This requires a stronger Redis delivery/locking design before claims of distributed correctness.

### Priority 3: Shared API replay protection

The Ed25519 replay cache is currently process-local. Move `(key_id, nonce)` replay state to shared PostgreSQL or equivalent durable storage for multiple replicas. Keep the existing cache semantics and auth tests.

### Priority 4: Matching settlement

Connect the matching engine to PostgreSQL settlement:

- Single accounting transaction for base and quote assets.
- Duplicate fill/execution prevention.
- Conservation/non-negativity checks.
- Idempotent execution settlement.

### Priority 5: Close GCEX-001 evidence gate

Run and inspect the live suite and evidence reporter:

```bash
cd /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange/lab
docker compose up -d
DATABASE_URL=postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab \
REDIS_URL=redis://127.0.0.1:63799/0 \
cargo test --workspace -- --ignored
```

Then run:

```bash
cargo test --workspace
cargo run -p evidence-reporter -- --output-dir ../reports --seed 20261214
```

Do not overwrite unrelated tracked evidence or report files without inspecting the diff.

## 5. Repository worktree warning

The GC-EXCHANGE worktree already contains many unrelated and partially overlapping modifications. Preserve them.

Major modified areas include:

- Exchange API
- Ledger and migration
- Evidence reporter
- Signing policy
- Invariant checker
- Matching engine
- CI/security/README
- Tracked evidence reports

Untracked areas include:

- `docs/architecture/`
- `lab/crates/exchange-api/src/binance.rs`
- `lab/crates/exchange-api/tests/`
- `web/`

Do not run broad format or destructive cleanup. Avoid `git reset`, `git checkout`, broad `cargo fmt`, and overwriting tracked report files.

## 6. Recommended first resume commands

```bash
cd /Users/chandrasekhars/Documents/GitHub/GoodCryptographers-Home/GC-Exchange
git --no-pager status --short
git branch --show-current
git --no-pager log -1 --oneline

cd lab
cargo check -p ledger -p exchange-api
cargo test -p exchange-api
```

Before live tests:

```bash
docker compose up -d
docker compose ps
```

Then inspect and wire the withdrawal route seam:

- `lab/crates/exchange-api/src/lib.rs`: `build_durable_authenticated_router`
- `lab/crates/ledger/src/lib.rs`: withdrawal methods
- `lab/crates/ledger/migrations/0001_init.sql`: withdrawal schema
- `lab/crates/exchange-api/tests/durable_api_live.rs`: HTTP test pattern

## 7. Acceptance criterion status

**GCEX-001 durable milestones (Priorities 1–5) are implemented and verified:**

- **Priority 1 (Durable Withdrawal Vertical Slice):** `POST /v1/withdrawals` and `POST /v1/withdrawals/{intent_id}/approve` wired into `build_durable_authenticated_router` (`ApiScope::Withdraw`), atomic escrow + intent + outbox persistence via `submit_durable_withdrawal` / `approve_durable_withdrawal` / `sign_durable_withdrawal`, proven across simulated router restart (`durable_http_withdrawal_lifecycle_survives_state_restart`).
- **Priority 2 (Multi-Replica Background Outbox Worker):** `PostgresAuditOutbox::deliver_one` acquires stream-scoped `pg_advisory_xact_lock`, recovers tail via `RedisAuditBus::recover_from_stream`, publishes via `XADD`, and commits `delivered_at`; `spawn_background_relay` wired into `GCEX_MODE=durable` and stress-tested across concurrent replicas (`chaos_multi_replica_outbox_relay_preserves_hash_chain`).
- **Priority 3 (Shared PostgreSQL API Replay Store):** `api_replay_nonces` table + `ApiAuthGuard::with_postgres_replay_store` (`verify_http_request_at_async`) prevents cross-replica replay (`durable_shared_postgres_replay_blocks_cross_replica_replay`).
- **Priority 4 (Single-Transaction Atomic Matching Settlement):** `settled_fills` table + `PostgresLedger::settle_fill_atomic` + `matching_engine::settle_fills_postgres` verified for atomic multi-leg settlement, idempotency, conflict rejection, and insufficient-balance rollback (`postgres_atomic_match_settlement_idempotency_conflict_and_rollback`).
- **Priority 5 (Evidence & Cross-Language Gate):**
  - `/opt/homebrew/bin/cargo-clippy --offline --workspace --all-targets -- -D warnings`: 0 warnings.
  - `cargo test --offline --workspace`: 68 passed, 0 failed, 10 ignored (live Docker).
  - `cargo test --offline --workspace -- --ignored --test-threads=1` (live Docker Compose PostgreSQL 16 + Redis 7): 10/10 passed.
  - `verify_3way_diff.sh`: 54 canonical lines identical across Rust, C++17 (ASan/UBSan), and Java 17.
  - `ctest` (C++17 & C11 OpenSSL 3): 100% pass; `node web/tests/verify_engine.mjs`: 6/6 passed; `evidence-reporter`: PASS.

## 8. Resume status

All Priorities 1–5 in this handoff document are completed and verified. Subsequent documentation, CI, and integration milestones completed in this cycle:

- **Audit & CFP Artifacts:** Created [`reports/GCEX-AUDIT-002-Cross-Language-OrderBook-And-Finality-Audit.md`](../reports/GCEX-AUDIT-002-Cross-Language-OrderBook-And-Finality-Audit.md) (4-language matching parity, `settle_fill_atomic`, multi-replica outbox advisory locking, `api_replay_nonces`, and `FinalityTracker` reorg safety) and [`publications/CFP-PROPOSAL-001-Cross-Language-Custody-Verification.md`](../publications/CFP-PROPOSAL-001-Cross-Language-Custody-Verification.md) (Days 61–90 conference CFP proposal with 40-minute outline and live demo runbook).
- **CI Formal Verification Upgrade:** Upgraded the formal verification CI job to real TLC model checking (`formal-tlc`) against `FrostNonceStateMachine` and `ChainFinalityReorg`.
- **Web UI ↔ Durable API Integration:** Integrated the Web UI client with the loopback-restricted durable API (`GCEX_MODE=durable`).

Keep `findings-private/` untracked and maintain Python-free (`0` `.py` files) workspace hygiene.
