# GC-EXCHANGE Verification Evidence Report (`GCEX-001`)

- **Generated At (UTC):** `2026-12-16T16:09:42.814672+00:00`
- **Git Commit:** `a5cf8f3`
- **Git Worktree:** `DIRTY (34 changed paths)`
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

| Check | `2-of-3` (Ed25519) | `2-of-3` (secp256k1) |
| :--- | :--- | :--- |
| Threshold Configuration | `2-of-3` | `2-of-3 (secp256k1)` |
| Synthetic DKG | `true` | `true` |
| Threshold Signing & Verification | `true` | `true` |
| Nonce Reuse Rejected (Consume-on-Sign) | `true` | `true` |
| Commitment Tampering / Substitution Rejected | `true` | `true` |
| Corrupted Partial Share Rejected (Identifiable Abort) | `true` | `true` |
| Sub-Threshold (`< t`) Signing Rejected | `true` | `true` |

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

---

## 4. Integer-Tick Matching Engine Invariants (`GCEX-04` / `H-006`)

| Invariant | Result |
| :--- | :--- |
| Orders Processed / Fills Executed (Seed `20261214`) | `134` / `56` |
| Total Fees Collected (Atomic Units) | `2650` |
| Dust Leaked (Atomic Units) | `0` |
| Price-Time Priority Holds | `true` |
| Base & Quote Ledger Conservation Holds | `true` |
| Overall Status | `PASS` |

---

## 5. Synthetic Chain Reorg & Deposit Finality (`GCEX-07` / `H-008`)

| Invariant | Result |
| :--- | :--- |
| Blocks / Reorgs Simulated (Seed `20261214`) | `22` / `2` |
| Deposits Finalized / Quarantined on Reorg | `12` / `4` |
| Duplicate Credits Prevented | `2` |
| Ledger Conservation Holds | `true` |
| Hash-Chained Audit Continuity | `true` |
| Overall Status | `PASS` |

---

## 6. Key Lifecycle, Rotation & HSM Boundary Invariants (`GCEX-08`)

| Invariant | Result |
| :--- | :--- |
| Epochs Rotated (Seed `20261214`) | `2` |
| Dual-Validity Window Verification | `true` |
| Expired / Retired Epoch Rejected | `true` |
| Immediately Revoked Epoch Rejected | `true` |
| Active-Only Signing Enforced | `true` |
| FROST 2-of-3 Epoch Rollover Verified | `true` |
| Overall Status | `PASS` |
