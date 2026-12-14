# GC-EXCHANGE Governance

## 1. Purpose & Operating Model
**GC-EXCHANGE** is an independent, individual-first security research programme under the **GoodCryptographers** initiative. Its governance model prioritizes scientific rigor, reproducibility, ethical vulnerability disclosure, and low administrative overhead so a solo researcher (and future vetted contributors) can execute high-impact security engineering without bureaucracy.

## 2. Maintainer & Decision Authority
- **Programme Lead / Maintainer:** `deeptechteach-eng` (GoodCryptographers).
- **Decision Scope:** Architecture choices, research domain prioritization, laboratory stack standards, disclosure timelines, and public publication approval.
- **Branch Protection:** `main` is the canonical branch. All laboratory code, invariant tests, and research documents should pass local verification (`cargo test`, `proptest`, formatting/lint checks) before merging or pushing.

## 3. Research Lifecycle
Every investigation follows a five-stage lifecycle:
1. **Hypothesis (`research/TAXONOMY_AND_BACKLOG.md`)**: Define the domain (`GCEX-01`..`10`), target assumption, failure mode, and falsifiable security invariant.
2. **Synthetic Reproduction (`lab/`, `cryptography/`, `mpc/`, `custody/`, `trading/`)**: Build an isolated, deterministic reproduction using synthetic keys, synthetic balances, and automated property/invariant tests.
3. **Evidence Capture (`reports/` or `findings-private/`)**: Generate reproducible machine-readable evidence (test logs, seed values, failing counterexamples).
4. **Responsible Disclosure (if external target affected)**: Report strictly through authorized VDP/bug-bounty channels using `reports/VULNERABILITY_REPORT_TEMPLATE.md`. Keep all embargoed material in gitignored `findings-private/`.
5. **Publication (`publications/`)**: After vendor remediation or coordinated disclosure expiry, publish sanitized methodology, defensive invariants, and regression tests.

## 4. Engineering & Cryptographic Standards
- **No Custom Production Crypto**: Never invent novel cryptographic primitives or protocols for production use. Start from peer-reviewed specifications and audited implementations (e.g., Zcash Foundation FROST crates, RFC 9591, Wycheproof).
- **Python-Free Laboratory**: Exchange and custody lab components use Rust (primary), with optional C/C++ or Java harnesses where target fidelity requires it.
- **Reproducibility First**: Every invariant check and benchmark must be runnable deterministically via `cargo test` and Docker Compose with explicit seeds and pinned dependencies.

## 5. Amendments
Changes to this governance document require a clear rationale recorded in the commit message and alignment with `SECURITY.md`.
