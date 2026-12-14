# GC-EXCHANGE 90-Day Roadmap

**Programme Window:** 14 December 2026 – 13 March 2027  
**Operating Mode:** Individual-first, Python-free (Rust-first + optional C/C++ & Java targets), isolated synthetic lab.

---

## Phase 1: Days 1–15 (14 Dec – 28 Dec 2026) — Foundation, Taxonomy & Threat Models
**Objective:** Establish repository governance, threat models, public source inventory, and `GCEX-001` design readiness.

- **Deliverables:**
  - Public `GoodCryptographers/GC-Exchange` repo with all 11 Section 10 directories and strictly gitignored `findings-private/`.
  - `README.md`, `GOVERNANCE.md`, `SECURITY.md`, `research/TAXONOMY_AND_BACKLOG.md`, `docs/LABORATORY_SPEC.md`, `docs/SPRINT_GCEX_001.md`, `reports/VULNERABILITY_REPORT_TEMPLATE.md`, `docs/GC-EXCHANGE-Programme.docx`, and `GC-EXCHANGE-Full-Package.zip`.
  - Threat models for `GCEX-01` (Cryptographic Primitives), `GCEX-02` (MPC / FROST), `GCEX-03` (Custody Authorization), and `GCEX-05` (Double-Entry Ledger).
  - Curated inventory of open-source Rust/C/C++/Java research targets and Wycheproof vector subsets.
- **Exit Gate:** All Section 12 deliverables verified and pushed; threat models and `H-001`..`H-005` hypotheses finalized.

---

## Phase 2: Days 16–30 (29 Dec 2026 – 12 Jan 2027) — Cryptographic Harness & MPC Invariants
**Objective:** Build and validate the `GCEX-01` and `GCEX-02` Rust cryptographic and FROST testing foundation.

- **Deliverables:**
  - `lab/` Rust Cargo workspace initialized with `crates/crypto-harness`.
  - Automated Wycheproof test-vector suite for Ed25519 and secp256k1 (acceptance + malleability/invalid-point rejection).
  - Reviewed Zcash Foundation FROST (`frost-ed25519` / `frost-secp256k1`) harness covering DKG, signing rounds, and adversarial negative tests:
    - Single-use nonce enforcement & zeroization.
    - Commitment-set substitution & rogue-share detection.
    - Sub-threshold signing rejection.
  - Optional C `libsecp256k1` differential check harness (CMake/Clang).
- **Exit Gate:** `cargo test` passes 100% of Wycheproof and FROST invariant tests with reproducible JSON/Markdown evidence output.

---

## Phase 3: Days 31–60 (13 Jan – 11 Feb 2027) — Isolated Synthetic Exchange Laboratory v0.1
**Objective:** Complete the `GCEX-001` end-to-end vertical slice integrating ledger, signing authorization, event bus, and automated invariant checking.

- **Deliverables:**
  - Docker Compose stack (PostgreSQL 16 + Redis Streams, localhost-only, synthetic data).
  - `crates/ledger`: Double-entry PostgreSQL ledger (`sqlx`, `i128` atomic units, idempotency, strict lock ordering).
  - `crates/signing-policy`: Synthetic custody authorization engine (quorum, velocity limits, allowlists, domain-separated digests bound to FROST signing).
  - `crates/exchange-api`: `axum` + `tokio` synthetic exchange/custody API.
  - `crates/invariant-checker` & `crates/evidence-reporter`: `proptest` concurrent fault-injection suite verifying conservation of value, non-negativity, authorization binding, and audit-chain integrity.
- **Exit Gate:** Full `GCEX-001` vertical slice runs end-to-end via Docker Compose + `cargo test --workspace` and generates a deterministic evidence report.

---

## Phase 4: Days 61–90 (12 Feb – 13 Mar 2027) — Source Assessments & First Research Publication
**Objective:** Apply the laboratory methodology to public open-source targets (and authorized VDP/bug-bounty scopes, if applicable) and publish the first flagship research artifact.

- **Deliverables:**
  - Deep-dive source audits on selected public Rust/C/C++/Java cryptographic, custody, or matching-engine targets (`GCEX-01`..`05`).
  - Any valid external findings documented privately in `findings-private/` and disclosed responsibly via `reports/VULNERABILITY_REPORT_TEMPLATE.md`.
  - Optional C++ or Java matching-engine target module added under `trading/` for cross-language invariant comparison (`H-006`).
  - First flagship public technical paper / research report published in `publications/` (e.g., *Formalizing and Testing End-to-End Custody & Threshold-Signing Invariants in Synthetic Exchange Architectures*).
- **Exit Gate:** Public research publication released in `publications/`, reproducible companion artifacts tagged in `GoodCryptographers/GC-Exchange`, and Days 91–180 roadmap drafted.
