# Wallet & Custody Authorization Module (`GCEX-03`)

Part of **GC-EXCHANGE** (`GoodCryptographers/GC-Exchange`) — covering **GCEX-03: Wallet & Custody Infrastructure Security** and its boundary with **GCEX-05** (Double-Entry Ledger) and **GCEX-10** (Tamper-Evident Audit).

## Purpose & Scope
This directory hosts custody policy models, canonical signing-payload specifications, and authorization invariant studies for synthetic institutional exchange wallets:
- **Signing-Authorization Policy Engine:** Destination allowlist enforcement, rolling-window atomic velocity caps, replay protection across `intent_id` and `(account_id, nonce)`, and $m$-of-$n$ distinct-approver quorum state machines (`Pending -> Approved -> Signed -> BroadcastSimulated | Rejected`).
- **Canonical Intent Serialization (`H-009`):** Domain-separated (`GCEX-V1-WITHDRAWAL-INTENT`), length-prefixed encoding guaranteeing a 1-to-1 bijection between the ledger-approved `WithdrawalIntent` and the SHA-256 digest signed by the FROST MPC cluster.
- **Concurrency & TOCTOU Hardening (`H-004`):** Atomic velocity-quota reservation and strict state transitions to prevent concurrent withdrawal bursts or approval replays from bypassing custody limits.
- **Tier & Audit Boundaries:** Modeling hot/warm/cold synthetic vault separation and hash-chained, correlation-ID-linked audit trails across policy decisions, ledger escrow locks, and signing receipts.

## Relationship to `lab/`
The core Rust authorization engine is implemented in [`../lab/crates/signing-policy`](../lab/crates/signing-policy), wired end-to-end through [`../lab/crates/exchange-api`](../lab/crates/exchange-api) and [`../lab/crates/ledger`](../lab/crates/ledger), and continuously verified by [`../lab/crates/invariant-checker`](../lab/crates/invariant-checker). Standalone policy specifications, concurrency stress models, and custody architecture notes live in this directory.

## Mapped Threat Model & Hypotheses
- **Threat Model:** [`../research/THREAT_MODELS.md`](../research/THREAT_MODELS.md) — Section 3 (`GCEX-03`) and Section 4 (`GCEX-05`).
- **Primary Hypotheses:**
  - **`H-004`**: Prevention of velocity-cap TOCTOU races, quorum bypasses, duplicate approvals, and replay attacks.
  - **`H-009`**: Collision-free canonical serialization binding ledger intents 1-to-1 with MPC signing payloads.
  - **`H-010`**: Complete, hash-chained audit lineage across API, policy, ledger, and FROST signing events.

## Running Current Lab Verification
```bash
cd ../lab && cargo test -p signing-policy && cargo test -p exchange-api && cargo test -p invariant-checker
```

## Research Guardrails
- **Python-Free Stack:** Rust-first (with optional C/C++ or Java custody-service targets).
- **Zero Real Wallets or Mainnet RPCs:** Use synthetic vault identifiers (`syn_*`), synthetic balances, and localhost-only containers exclusively ([`../SECURITY.md`](../SECURITY.md)).
- **Responsible Disclosure:** Keep any external authorized audit drafts exclusively in gitignored `../findings-private/` ([`../GOVERNANCE.md`](../GOVERNANCE.md)).
