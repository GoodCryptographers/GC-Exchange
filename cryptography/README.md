# Cryptography Research Module (`GCEX-01`)

Part of **GC-EXCHANGE** (`GoodCryptographers/GC-Exchange`) — covering **GCEX-01: Cryptographic Primitives & Implementation Security**.

## Purpose & Scope
This directory hosts standalone cryptographic edge-case corpora, differential verification harnesses, and implementation-security notes for primitives used across centralized exchanges and custody stacks:
- **Signature Canonicality & Malleability:** Strict Ed25519 verification (`verify_strict`, rejecting small-order/torsion points and non-canonical $S \ge \ell$) and ECDSA/secp256k1 strict DER + BIP-62 low-$S$ enforcement.
- **Wycheproof Vector Testing:** Automated validation against Project Wycheproof test vectors and custom synthetic edge-case JSON vectors.
- **Cross-Implementation Differential Harnesses (Planned):** C/C++ harnesses for `bitcoin-core/secp256k1` (`libsecp256k1`) and OpenSSL/BoringSSL built with CMake + Clang (`-fsanitize=address,undefined`) and cross-checked against Rust crates (`k256`, `ed25519-dalek`).
- **Implementation Hygiene:** Constant-time comparison checks and key-material zeroization verification (`zeroize`).

## Relationship to `lab/`
The core Rust Wycheproof test runner lives in the isolated laboratory workspace at [`../lab/crates/crypto-harness/src/wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs) and feeds deterministic verification summaries into [`../lab/crates/evidence-reporter`](../lab/crates/evidence-reporter). Standalone native harnesses (such as `c-secp256k1-harness/`) and supplementary synthetic vector corpora are organized under this directory.

## Mapped Threat Model & Hypotheses
- **Threat Model:** [`../research/THREAT_MODELS.md`](../research/THREAT_MODELS.md) — Section 1 (`GCEX-01`).
- **Primary Hypothesis:** **`H-001`** ([`../research/TAXONOMY_AND_BACKLOG.md`](../research/TAXONOMY_AND_BACKLOG.md)) — ensuring non-canonical Ed25519/secp256k1 signatures and malformed encodings are deterministically rejected while all valid Wycheproof vectors pass.

## Running Current Lab Verification
```bash
cd ../lab && cargo test -p crypto-harness wycheproof
```

## Research Guardrails
- **Python-Free Stack:** Rust, C, and C++ only (no Python scripts or harnesses).
- **No Custom Production Crypto:** Study and test peer-reviewed standards and audited implementations only ([`../GOVERNANCE.md`](../GOVERNANCE.md)).
- **100% Synthetic Data:** Never place real private keys, live signing material, or non-public findings in this directory ([`../SECURITY.md`](../SECURITY.md)).
