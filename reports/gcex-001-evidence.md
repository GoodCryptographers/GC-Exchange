# GC-EXCHANGE Verification Evidence Report (`GCEX-001`)

- **Generated At (UTC):** `2026-12-14T09:16:47.053693+00:00`
- **Git Commit:** `57381f3`
- **Deterministic Seed:** `20261214`
- **Overall Status:** **PASS (ALL GREEN)**
- **Stack Mode:** 100% Python-Free, Isolated Synthetic Rust Laboratory

---

## 1. Wycheproof Cryptographic Vector Suites (`GCEX-01` / `H-001`)

| Suite | Total Vectors | Valid Passed | Invalid Rejected | Acceptable (Pass / Reject) | Failures | Status |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `wycheproof-ed25519-strict` | 150 | 88 | 62 | 0 / 0 | 0 | PASS |
| `wycheproof-ecdsa-secp256k1-sha256` | 463 | 164 | 299 | 0 / 0 | 0 | PASS |

---

## 2. FROST Threshold-Signing Security Suite (`GCEX-02` / `H-002`, `H-003`)

| Check | Result |
| :--- | :--- |
| Threshold Configuration | `2-of-3` |
| Synthetic DKG | `true` |
| Threshold Signing & Verification | `true` |
| Nonce Reuse Rejected (Consume-on-Sign) | `true` |
| Commitment Tampering / Substitution Rejected | `true` |
| Corrupted Partial Share Rejected (Identifiable Abort) | `true` |
| Sub-Threshold (`< t`) Signing Rejected | `true` |

---

## 3. End-to-End Ledger, Policy, FROST Binding & Audit Chain (`GCEX-03`, `GCEX-05`, `GCEX-10`)

| Invariant | Result |
| :--- | :--- |
| Operations Executed (Seed `20261214`) | `200` |
| Ledger Entries / Accounts | `108` / `6` |
| Global Balance Sum / Postings Sum | `0` / `0` |
| Conservation Holds ($\sum \text{debits} = \sum \text{credits}$) | `true` |
| Non-Negativity Holds (Zero Negative User Accounts) | `true` |
| Idempotency Verified | `true` |
| Policy Velocity Cap Enforced (`H-004`) | `true` |
| 1-to-1 FROST Authorization Binding Verified (`H-009`) | `true` |
| Hash-Chained Audit Continuity (`H-010`) | `true` (108 events) |
