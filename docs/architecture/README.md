# GC-Exchange Architecture

## Status

This repository is a **synthetic exchange and custody security research laboratory**. It is not a production exchange, custody platform, or HSM implementation.

## System of record boundaries

- The PostgreSQL ledger is the intended financial system of record.
- The in-memory ledger is a test and differential-verification implementation.
- The matching engine owns order matching semantics and publishes executions.
- Matching settlement must be a single accounting transaction spanning both assets.
- The signing-policy engine owns synthetic authorization state.
- MPC nonce and signing state must be durable before any signature attempt.
- Audit data must be delivered from a transactional outbox rather than independent side effects.
- API replay protection must be shared by all API replicas.

## Runtime architecture

```mermaid
flowchart LR
    API[Scoped Ed25519 API] --> WG[Withdrawal Workflow]
    API --> ME[Matching Engine]
    ME --> EX[Execution Log]
    EX --> SET[Settlement Transaction]
    SET --> LEDGER[PostgreSQL Ledger]
    LEDGER --> OUT[Transactional Outbox]
    OUT --> AUDIT[Tamper-Evident Audit]
    WG --> POLICY[Policy Engine]
    WG --> ESCROW[Ledger Escrow]
    POLICY --> MPC[Durable MPC Session State]
```

## Mandatory invariants

- No executable API may expose unauthenticated privileged operations.
- Base and quote settlement must commit or fail together.
- Every withdrawal has one durable state machine and idempotency key.
- Ledger postings must balance and preserve account and asset invariants.
- Duplicate executions cannot create duplicate credits or fills.
- Forks cannot overwrite finalized deposit observations.
- Nonce state cannot regress or permit reuse.
- All evidence artifacts must include source and environment provenance.

## Maturity boundaries

The following components are simulation-grade:

- HSM slots
- API key registries
- replay caches
- audit chains
- MPC clusters
- in-memory ledger state
- synthetic PostgreSQL/Redis orchestration

Any production claim requires replacing these with deployed, durable, externally audited components.
