# GC Exchange Laboratory v0.1 (`GCEX-001`)

100% Python-free, Rust-first isolated synthetic exchange and custody security research laboratory.

## Safety Guarantees
- **100% synthetic data**: synthetic FROST key shares, synthetic accounts, synthetic balances, synthetic withdrawal intents.
- **Localhost-only**: `docker-compose.yml` binds PostgreSQL (`127.0.0.1:54329`) and Redis (`127.0.0.1:63799`) strictly to loopback.
- **Zero `unsafe` code**: enforced at workspace level via `[workspace.lints.rust] unsafe_code = "forbid"`.

## Workspace Crates
- `crates/crypto-harness`: Wycheproof Ed25519 & secp256k1 vector runners + Zcash Foundation `frost-ed25519` 2-of-3 DKG, single-use nonce state machine, and adversarial negative tests (`H-001`, `H-002`, `H-003`).
- `crates/signing-policy`: Canonical length-prefixed domain-separated `WithdrawalIntent` serialization, allowlist, velocity cap, `m-of-n` quorum, replay protection, and FROST authorization binding (`H-004`, `H-009`).
- `crates/ledger`: Double-entry ledger (`i128` atomic units, zero floating point) with both deterministic in-memory and PostgreSQL 16 (`sqlx`) backends + hash-chained in-memory and Redis Streams (`redis-rs`) audit buses (`H-005`, `H-010`).
- `crates/exchange-api`: `axum` + `tokio` synthetic exchange/custody HTTP API connecting ledger, policy engine, FROST signer, and audit stream.
- `crates/invariant-checker`: `proptest` state-machine and concurrent invariant verification suites.
- `crates/evidence-reporter`: Deterministic JSON + Markdown evidence bundle generator writing to `../reports/`.

## Running Verification

### Self-Contained Mode (No Docker Required)
```bash
cd lab
cargo test --workspace
cargo run -p evidence-reporter -- --output-dir ../reports --seed 20261214
```

### Live PostgreSQL + Redis Mode (Docker Compose)
```bash
cd lab
docker compose up -d
DATABASE_URL=postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab \
REDIS_URL=redis://127.0.0.1:63799/0 \
cargo test --workspace -- --ignored
```

### API Modes
```bash
# In-memory deterministic synthetic runtime (default)
cd lab
cargo run -p exchange-api

# PostgreSQL ledger + Redis audit outbox runtime
DATABASE_URL=postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab \
REDIS_URL=redis://127.0.0.1:63799/0 \
GCEX_MODE=durable \
GCEX_BIND_ADDR=127.0.0.1:8088 \
cargo run -p exchange-api

# Live HTTP persistence test
cargo test -p exchange-api --test durable_api_live -- --ignored --nocapture
```
