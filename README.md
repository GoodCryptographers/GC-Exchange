# GC-EXCHANGE

Part of the **GoodCryptographers** initiative (`GoodCryptographers/GC-Exchange`).

> **Think Deep. Break Assumptions. Build Secure.**

## Mission
**GC-EXCHANGE** is an independent, internationally competitive exchange-security research programme focused on centralized cryptocurrency exchanges and institutional custody infrastructure. Designed as an individual-first, reproducible engineering programme, it investigates cryptographic primitives, threshold signing (MPC), custody authorization workflows, trading-engine integrity, and double-entry financial ledger invariants.

## Scope & Responsible Research Rules
All research conducted under GC-EXCHANGE operates strictly within three boundaries:
1. **Public Source & Protocol Analysis**: Open-source cryptographic libraries, threshold-signing implementations, custody toolkits, and public exchange protocols.
2. **Authorized Bug-Bounty & VDP Engagements**: Testing live or staging systems *only* under explicit written authorization or published Vulnerability Disclosure / Bug Bounty scopes.
3. **Isolated Synthetic Laboratory**: All experimental reproduction, fault injection, and invariant checking runs locally on **100% synthetic data** — never real funds, live credentials, customer PII, or unauthorized live network connections.

Private vulnerability drafts and active disclosure materials live exclusively in the gitignored `findings-private/` directory and are never committed to this public repository.

## Ten Research Domains

| Domain ID | Research Area | Priority |
| :--- | :--- | :--- |
| **GCEX-01** | Cryptographic Primitives & Implementation Security | Critical |
| **GCEX-02** | MPC & Threshold Signing (FROST / Threshold ECDSA & EdDSA) | Critical |
| **GCEX-03** | Wallet & Custody Infrastructure Security | Critical |
| **GCEX-04** | Trading-Engine & Matching-Engine Integrity | Critical |
| **GCEX-05** | Double-Entry Ledger & Financial Consistency | High |
| **GCEX-06** | Exchange APIs, Authentication & Authorization | High |
| **GCEX-07** | Blockchain Integration, Reorgs & Deposit/Withdrawal Finality | High |
| **GCEX-08** | Key Lifecycle, HSM Boundaries & Secrets Management | High |
| **GCEX-09** | Infrastructure & Software Supply-Chain Security | Medium |
| **GCEX-10** | Monitoring, Tamper-Evident Audit & Anomaly Detection | Medium |

**Initial Specialization:** `GCEX-01` & `GCEX-02` — MPC & Cryptography, starting from a reviewed FROST implementation (`frost-ed25519` / `frost-secp256k1`). We do **not** invent new production cryptographic protocols.

## Technology Stack (Python-Free, Exchange-Realistic)
Production cryptocurrency exchanges and custody engines are engineered in systems and JVM languages. GC-EXCHANGE mirrors real-world exchange architecture with a **Python-free** laboratory stack:
- **Core Lab & Services (Rust)**: Cargo workspace, `axum` + `tokio` for synthetic exchange/custody APIs, `sqlx` (PostgreSQL) for the double-entry ledger, and `redis-rs` (Redis Streams) for deterministic event pipelines.
- **Cryptography & MPC (Rust)**: Reviewed Zcash Foundation FROST crates (`frost-ed25519`, `frost-secp256k1`) and Wycheproof + custom JSON test vectors.
- **Invariant & Property-Based Verification (Rust)**: `proptest`, `cargo test`, and `cargo-fuzz` / libFuzzer.
- **Optional Target Modules (C / C++ & Java)**: C/C++ (CMake/Clang) harnesses for matching-engine prototypes and native crypto libraries (`libsecp256k1`, OpenSSL/BoringSSL); Java (Gradle/JUnit 5/jqwik) targets for JVM-based exchange and custody services.
- **Reproducible Orchestration**: Docker Compose with deterministic JSON/Markdown evidence reports.

## Repository Map

```text
GC-Exchange/
├── research/          # Domain taxonomy, threat models, hypothesis backlog
├── cryptography/      # Wycheproof harnesses, primitive test vectors, constant-time checks
├── mpc/               # FROST / threshold signing models, nonce/state-machine invariant tests
├── custody/           # Synthetic signing-authorization policies, quorum & policy engines
├── trading/           # Matching-engine invariants, C/C++/Rust/Java target harnesses
├── lab/               # Isolated GC Exchange Laboratory (Cargo workspace + Docker Compose)
├── tools/             # Verification utilities, invariant checkers, evidence reporters
├── findings-private/  # LOCAL-ONLY (gitignored): active VDP/bug-bounty drafts & evidence
├── publications/      # Public research writeups, advisories, whitepapers
├── reports/           # Standardized vulnerability report templates & sanitized audit reports
└── docs/              # Programme document (.docx), Lab Spec, 90-Day Roadmap, Sprint Plans
```

## Key Documents
- [docs/architecture/README.md](docs/architecture/README.md) — Principal architecture boundaries and system-of-record decisions.
- [GOVERNANCE.md](GOVERNANCE.md) — Programme governance, research lifecycle, and publication ethics.
- [SECURITY.md](SECURITY.md) — Safe-harbor research policy, disclosure rules, and secret-handling controls.
- [research/TAXONOMY_AND_BACKLOG.md](research/TAXONOMY_AND_BACKLOG.md) — 10-domain taxonomy, public research candidates, and initial hypothesis backlog.
- [research/THREAT_MODELS.md](research/THREAT_MODELS.md) — Phase 1 threat models (`GCEX-01`, `GCEX-02`, `GCEX-03`, `GCEX-05`) and invariant traceability matrix.
- [docs/LABORATORY_SPEC.md](docs/LABORATORY_SPEC.md) — Detailed isolated Python-free Rust/C++/Java laboratory specification.
- [docs/90_DAY_ROADMAP.md](docs/90_DAY_ROADMAP.md) — 90-day execution roadmap (14 Dec 2026 – 13 Mar 2027).
- [docs/DAYS_91_180_ROADMAP.md](docs/DAYS_91_180_ROADMAP.md) — Phase 5–7 continuation roadmap (14 Mar – 11 Jun 2027).
- [docs/SPRINT_GCEX_001.md](docs/SPRINT_GCEX_001.md) — Initial `GCEX-001` vertical-slice sprint plan.
- [publications/GCEX-PAPER-001-Synthetic-Exchange-Custody-Invariants.md](publications/GCEX-PAPER-001-Synthetic-Exchange-Custody-Invariants.md) — Flagship research paper on end-to-end custody and threshold-signing invariants.
- [publications/GCEX-PAPER-002-Cross-Language-Differential-And-Formal-Verification.md](publications/GCEX-PAPER-002-Cross-Language-Differential-And-Formal-Verification.md) — Second flagship paper on 3-way differential verification, fuzzing/chaos, TLA+, and Kani proofs.
- [tools/diff-orderbook/README.md](tools/diff-orderbook/README.md) — 3-way Rust ↔ C++17 ↔ Java 17 matching-engine differential harness (`H-006`).
- [trading/cpp-matching-engine/README.md](trading/cpp-matching-engine/README.md) — C++17 ASan/UBSan integer-tick matching-engine target (`H-006`).
- [trading/java-orderbook-target/README.md](trading/java-orderbook-target/README.md) — Java 17 integer-tick order-book target (`H-006` 3-way Rust ↔ C++17 ↔ Java 17 parity).
- [cryptography/c-openssl-harness/README.md](cryptography/c-openssl-harness/README.md) — C11 OpenSSL 3 differential crypto harness (`H-001`, `H-009`, `GCEX-08`).
- [docs/formal/README.md](docs/formal/README.md) — TLA+ formal specifications for FROST nonces (`H-002`/`H-003`) and shallow-reorg deposit finality (`H-008`).
- [reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md](reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md) — Phase 7 sanitized open-source cryptographic differential audit.
- [reports/VULNERABILITY_REPORT_TEMPLATE.md](reports/VULNERABILITY_REPORT_TEMPLATE.md) — Standardized template for authorized vulnerability disclosures.
- [docs/GC-EXCHANGE-Programme.docx](docs/GC-EXCHANGE-Programme.docx) — Polished programme reference document.
- [docs/architecture/README.md](docs/architecture/README.md) — Principal architecture boundaries and system-of-record decisions.

## Maintainer
- **Organization:** [GoodCryptographers](https://github.com/GoodCryptographers)
- **Maintainer:** `deeptechteach-eng`
- **Default Branch:** `main`
