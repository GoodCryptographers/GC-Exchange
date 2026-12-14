# MPC & Threshold Signing Module (`GCEX-02`)

Part of **GC-EXCHANGE** (`GoodCryptographers/GC-Exchange`) — covering **GCEX-02: MPC & Threshold Signing (FROST / RFC 9591)**.

## Purpose & Scope
This directory hosts protocol models, adversarial coordinator/participant test harnesses, and state-machine security analyses for threshold signing schemes used in institutional custody:
- **Reviewed RFC 9591 FROST Implementations:** Starting from Zcash Foundation's `frost-ed25519` (and planned `frost-secp256k1`) crates—never custom production threshold protocols.
- **Distributed Key Generation (DKG):** Verifying multi-round DKG consistency (`part1`..`part3`), group verifying-key consensus, and resistance to rogue-key or malformed-share injection.
- **Single-Use Nonce State Machines:** Enforcing strict consume-on-sign nonce semantics (`active_nonces` -> `consumed_sessions`) to eliminate nonce reuse across signing rounds or error retries.
- **Adversarial Coordinator & Identifiable Abort:** Modeling commitment-set substitution between Round 1 and Round 2, corrupted partial signature share detection, sub-threshold ($< t$) rejection, and future share-refresh / resharing desynchronization checks.

## Relationship to `lab/`
The synthetic 2-of-3 FROST Ed25519 custody cluster and its positive/negative security suite live in [`../lab/crates/crypto-harness/src/frost_signer.rs`](../lab/crates/crypto-harness/src/frost_signer.rs), integrated with [`../lab/crates/signing-policy`](../lab/crates/signing-policy) and reported by [`../lab/crates/evidence-reporter`](../lab/crates/evidence-reporter). Standalone protocol state-machine experiments, adversarial interleaving harnesses, and `frost-secp256k1` evaluations are organized under this directory.

## Mapped Threat Model & Hypotheses
- **Threat Model:** [`../research/THREAT_MODELS.md`](../research/THREAT_MODELS.md) — Section 2 (`GCEX-02`).
- **Primary Hypotheses:**
  - **`H-002`**: Single-use Round 1 nonce enforcement and duplicate session rejection.
  - **`H-003`**: Coordinator commitment-set substitution detection, corrupted partial-share identifiable abort, and sub-threshold ($< t$) rejection.
  - **`H-010`**: Correlation-ID-linked audit visibility for signing attempts and failures.

## Running Current Lab Verification
```bash
cd ../lab && cargo test -p crypto-harness frost
```

## Research Guardrails
- **Python-Free Stack:** Rust-first (with optional C/C++ reference harnesses).
- **Reviewed Specifications Only:** Follow RFC 9591 and audited FROST crates; do not invent custom production MPC primitives ([`../GOVERNANCE.md`](../GOVERNANCE.md)).
- **Strictly Synthetic Key Shares:** All DKG runs use deterministic synthetic RNG seeds inside the isolated lab—zero real custody keys or funds ([`../SECURITY.md`](../SECURITY.md)).
