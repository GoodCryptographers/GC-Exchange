# Trading & Matching-Engine Integrity Module (`GCEX-04`)

Part of **GC-EXCHANGE** (`GoodCryptographers/GC-Exchange`) — covering **GCEX-04: Trading-Engine & Matching-Engine Integrity** and its settlement interface with **GCEX-05: Double-Entry Ledger & Financial Consistency**.

## Purpose & Scope
This directory hosts synthetic order-book and matching-engine security models designed to investigate high-impact financial-integrity failure modes in exchange trading cores:
- **Fixed-Point & Integer-Tick Conservation (`H-006`):** Preventing rounding discrepancies, dust leakage, or integer overflow/underflow during partial fills and fee calculations across maker, taker, and exchange fee accounts using exact atomic integer units (`i128` / integer ticks—zero floating point).
- **Matching-Engine Invariants:** Verifying strict price-time priority, self-trade prevention (STP) enforcement, cancel-vs.-fill race safety, and deterministic event-log replay.
- **Cross-Language Target Fidelity:** Mirroring production exchange stacks in systems and JVM languages without Python.

## Planned Multi-Language Targets (Phase 4)
Per [`../docs/LABORATORY_SPEC.md`](../docs/LABORATORY_SPEC.md) (§5) and [`../docs/90_DAY_ROADMAP.md`](../docs/90_DAY_ROADMAP.md) (Phase 4):
- **`cpp-matching-engine/` (Planned):** Native C++ order-book/matching prototype built with CMake + Clang (`-fsanitize=address,undefined`), tested with GoogleTest / libFuzzer and cross-checked against Rust reference invariants.
- **`java-orderbook-target/` (Planned):** JVM Disruptor-style order-book target built with Gradle and verified with JUnit 5 + `jqwik` property-based tests.

## Relationship to `lab/`
Every simulated trade fill settled by a target in this directory must satisfy the double-entry accounting invariants enforced by [`../lab/crates/ledger`](../lab/crates/ledger) and [`../lab/crates/invariant-checker`](../lab/crates/invariant-checker): global conservation ($\sum \text{debits} = \sum \text{credits}$), non-negative user/escrow balances, and idempotent settlement posting.

## Mapped Hypotheses & Roadmap
- **`H-006` (Primary — `GCEX-04`):** Total asset conservation across maker + taker + fee ledger accounts holds to the smallest atomic unit under arbitrary partial fills ([`../research/TAXONOMY_AND_BACKLOG.md`](../research/TAXONOMY_AND_BACKLOG.md)).
- **`H-005` (Settlement Interface — `GCEX-05`):** Concurrent fills, cancels, and withdrawals preserve double-entry conservation and non-negativity ([`../research/THREAT_MODELS.md`](../research/THREAT_MODELS.md) §4).

## Running Current Settlement-Ledger Invariants
```bash
cd ../lab && cargo test -p ledger && cargo test -p invariant-checker
```

## Research Guardrails
- **Python-Free Stack:** Rust, C/C++, and Java only.
- **100% Synthetic Order Flow:** No live market data feeds, live exchange APIs, or real funds ([`../SECURITY.md`](../SECURITY.md), [`../GOVERNANCE.md`](../GOVERNANCE.md)).
