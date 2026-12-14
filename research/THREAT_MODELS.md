# GC-EXCHANGE Phase 1 Security Threat Models

**Programme:** GC-EXCHANGE (`GoodCryptographers/GC-Exchange`)  
**Phase Coverage:** Phase 1 Core Domains — `GCEX-01`, `GCEX-02`, `GCEX-03`, and `GCEX-05` (with cross-cutting auditability `GCEX-10`)  
**Operating Mode:** Strictly defensive, Python-free (Rust-first + optional C/C++ & Java targets), isolated synthetic laboratory (`SECURITY.md`, `GOVERNANCE.md`)

> **Research Boundary Notice:** All threat models below describe **defensive security analysis and invariant verification** executed exclusively against synthetic keys, synthetic threshold shares, synthetic accounts, and isolated local containers in [`lab/`](../lab/). No live exchange infrastructure, real funds, customer PII, or production credentials are in scope.

---

## 0. Cross-Domain Architecture & Threat-Model Index

In the **GC Exchange Laboratory v0.1** vertical slice ([`docs/LABORATORY_SPEC.md`](../docs/LABORATORY_SPEC.md)), four Phase 1 security domains interlock end-to-end:

```text
Caller / Synthetic Client
        │
        ▼
[exchange-api (axum/tokio)] ───────────────────────┐
        │                                          │ (GCEX-10: Hash-Chained Audit)
        ├──────────────────────────┐               ▼
        ▼                          ▼        [InMemoryAuditBus / RedisAuditBus]
[GCEX-05: ledger]        [GCEX-03: signing-policy]
 Double-entry (i128),     Allowlist, velocity cap,
 row locks, idempotency   m-of-n quorum, canonical digest
                                   │
                                   ▼
                         [GCEX-02: crypto-harness (FROST)]
                          2-of-3 DKG, single-use nonces,
                          commitment check, identifiable abort
                                   │
                                   ▼
                         [GCEX-01: crypto-harness (Primitives)]
                          Strict Ed25519 & secp256k1 verification
                          (Wycheproof vector suites)
```

| Domain ID | Domain Name | Mapped Hypotheses | Primary Lab Crates |
| :--- | :--- | :--- | :--- |
| **GCEX-01** | Cryptographic Primitives & Implementation Security | `H-001` | `lab/crates/crypto-harness`, `lab/crates/evidence-reporter` |
| **GCEX-02** | MPC & Threshold Signing (FROST / RFC 9591) | `H-002`, `H-003`, `H-010` | `lab/crates/crypto-harness`, `lab/crates/evidence-reporter` |
| **GCEX-03** | Wallet & Custody Authorization Infrastructure | `H-004`, `H-009`, `H-010` | `lab/crates/signing-policy`, `lab/crates/exchange-api`, `lab/crates/invariant-checker` |
| **GCEX-05** | Double-Entry Ledger & Financial Consistency | `H-005`, `H-010` | `lab/crates/ledger`, `lab/crates/exchange-api`, `lab/crates/invariant-checker` |

---

## 1. GCEX-01 — Cryptographic Primitives & Implementation Security

### 1.1 Assets Protected
- **Signature Unforgeability & Canonicality:** Integrity of Ed25519 and ECDSA/secp256k1 signature verification used to authenticate API requests, withdrawal authorizations, and threshold custody receipts.
- **Public-Key & Point Validity:** Assurance that deserialized public keys and curve points lie on the prime-order subgroup (rejecting small-subgroup/torsion points and invalid-curve encodings).
- **Cross-Implementation Determinism:** Identical accept/reject semantics across Rust verification crates (`ed25519-dalek`, `k256`) and planned native C/C++ harnesses (`libsecp256k1`, OpenSSL/BoringSSL).
- **Secret-Key Confidentiality:** Protection of synthetic signing keys and ephemeral scalars against memory residue and non-constant-time leakage.

### 1.2 Trust Boundaries
- **TB-01.1 (Untrusted Wire Input -> Primitive Parser/Verifier):** External callers or compromised upstream services supply arbitrary bytes for signatures, public keys, DER structures, SEC1 points, and messages.
- **TB-01.2 (Wrapper / FFI Boundary):** Abstraction boundaries between application logic and cryptographic libraries (e.g., strict vs. permissive verification APIs such as `verify` vs. `verify_strict`, or Rust <-> C FFI wrappers) where misconfigured flags can silently accept malleable or non-canonical encodings.
- **TB-01.3 (Secret Memory Lifecycle Boundary):** In-memory handling of signing keys and nonces across allocation, signing, error unwinding, and deallocation (`zeroize`).

### 1.3 Attacker Capabilities
- **Arbitrary Input Crafting:** Can submit malformed DER lengths, BER-encoded integers, leading zero padding, trailing garbage bytes, high-$S$ ECDSA signatures ($s > n/2$), non-canonical Ed25519 scalars ($S \ge \ell$), identity/small-order points, or truncated key/signature buffers.
- **Cross-Parser Exploitation:** Can attempt to exploit verification-rule discrepancies between two services (e.g., an API gateway accepting a malleable signature that a custody verifier or blockchain node hashes differently).
- **Oracle & Timing Observation:** Can observe accept/reject outcomes and response latencies in local synthetic benchmarks.
- **Explicit Limits:** Cannot break ECDLP on Curve25519 or secp256k1, nor find SHA-256/SHA-512 collisions.

### 1.4 Threat Scenarios & Mapped Hypotheses

| Threat ID | Hypothesis | Scenario & Failure Mode | Security Impact |
| :--- | :--- | :--- | :--- |
| **T-01.1** | **`H-001`** | **Non-Canonical Ed25519 Signature / Small-Order Point Acceptance:** A naive wrapper calls permissive verification instead of strict verification, accepting non-canonical $S \ge \ell$, non-canonical $R$/$A$ encodings, or small-order torsion public keys/commitments. | Verification divergence across exchange components; replay or signature-deduplication bypass. |
| **T-01.2** | **`H-001`** | **ECDSA/secp256k1 High-$S$ Malleability & Non-Strict DER:** An attacker mutates a valid signature $(r, s)$ into $(r, n - s)$ or injects non-canonical ASN.1 DER padding/length encodings; permissive decoders accept the mutated bytes. | Transaction/receipt hash malleability; idempotency or audit-hash bypass when indexing by raw signature bytes. |
| **T-01.3** | **`H-001`** | **Malformed Key / Invalid-Curve Point Parsing:** Crafted SEC1 or 32-byte key buffers trigger panics, undefined behavior (in C/C++ harnesses), or silent fallback to identity/zero points. | Verification bypass or denial of service in custody verification pipelines. |
| **T-01.4** | *(Cross-cutting `GCEX-08`)* | **Secret-Dependent Branching or Unzeroized Memory:** Non-constant-time scalar handling or retained secret bytes on the stack/heap after signing errors. | Key-material exposure under local side-channel or crash-dump inspection. |

### 1.5 Security Invariants
- **`INV-01.1` (Strict Ed25519 Verification):** All Ed25519 verification in the laboratory uses `ed25519_dalek::VerifyingKey::verify_strict`, deterministically rejecting malleable scalars, non-canonical encodings, and small-order keys.
- **`INV-01.2` (Strict DER & BIP-62 Low-$S$ ECDSA):** All secp256k1 ECDSA verification enforces strict DER parsing and rejects high-$S$ malleable signatures by default (`k256::ecdsa::VerifyingKey::verify`); normalization (`normalize_s`) is restricted strictly to explicit differential-testing harnesses where canonicality is checked separately.
- **`INV-01.3` (100% Wycheproof Parity):** Every `Valid` Wycheproof vector in configured Ed25519 and ECDSA/secp256k1 suites must pass, and every `Invalid` vector must be rejected without panics.
- **`INV-01.4` (Memory-Safe Core Workspace):** Workspace Rust crates enforce `unsafe_code = "forbid"` (`lab/Cargo.toml`) and rely on peer-reviewed crates with `zeroize` support; no custom production primitives are introduced (`GOVERNANCE.md`).

### 1.6 Automated Lab Verification Mapping
- **`lab/crates/crypto-harness`** ([`src/wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs)):
  - `run_wycheproof_ed25519()` & test `wycheproof_ed25519_all_vectors_pass` — executes embedded `wycheproof::eddsa::TestName::Ed25519` against `EdVerifyingKey::verify_strict`.
  - `run_wycheproof_ecdsa_secp256k1()` & test `wycheproof_ecdsa_secp256k1_all_vectors_pass` — executes embedded `wycheproof::ecdsa::TestName::EcdsaSecp256k1Sha256` against `k256` strict DER decoding.
  - Test `k256_strict_mode_rejects_high_s_malleable_wycheproof_vector` — directly verifies `H-001` by asserting high-$S$ malleable Wycheproof vectors fail default strict `k256` verification.
- **`lab/crates/evidence-reporter`** ([`src/main.rs`](../lab/crates/evidence-reporter/src/main.rs)):
  - Serializes `wycheproof_ed25519` and `wycheproof_ecdsa_secp256k1` (`WycheproofSuiteSummary`) into deterministic `reports/gcex-001-evidence.{json,md}`.
- **Planned Multi-Language Extension (`cryptography/`):** C `libsecp256k1` differential harness built with CMake + Clang (`-fsanitize=address,undefined`) cross-checked against `k256`.

---

## 2. GCEX-02 — MPC & Threshold Signing (FROST / RFC 9591)

### 2.1 Assets Protected
- **Threshold Group Signing Authority:** The $t$-of-$n$ group verifying key (`PublicKeyPackage`) authorizing synthetic custody withdrawals (e.g., 2-of-3 Ed25519 FROST).
- **Participant Secret Signing Shares ($s_i$):** Each signer's long-term secret share held inside its `KeyPackage`; compromise of $s_i$ reduces the effective threshold from $t$ to $t - 1$.
- **Single-Use Signing Nonces ($(d_i, e_i)$):** Per-session hiding and binding nonces (`SigningNonces`) whose reuse across distinct messages or commitment sets directly compromises $s_i$.
- **Session Transcript Integrity & Signer Accountability:** Binding between Round 1 commitments, the target message, Round 2 partial shares, and identifiable-abort attribution.

### 2.2 Trust Boundaries
- **TB-02.1 (Untrusted Coordinator <-> Signing Participants):** The signing coordinator orchestrates Round 1 commitment collection, constructs `SigningPackage`, and aggregates Round 2 `SignatureShare` responses. Under RFC 9591, the coordinator is **untrusted for unforgeability** and may act maliciously.
- **TB-02.2 (Byzantine Minority $< t$ <-> Honest Signers):** Up to $t - 1$ signing nodes may collude, deviate from DKG/signing rounds, or emit corrupted shares without being able to forge a valid group signature.
- **TB-02.3 (Participant State Machine <-> Nonce Store):** Local isolation between `active_nonces` (in-flight Round 1 commitments) and `consumed_sessions` (permanently retired sessions) within each `ParticipantState`.

### 2.3 Attacker Capabilities
- **Adversarial Coordinator:** Can drop, reorder, replay, or substitute commitments across sessions; can deliver mismatched `SigningPackage` payloads to participants; can re-invoke Round 1 or Round 2 with an already-used `SessionId`.
- **Byzantine Signers ($< t$):** Can inject altered commitments, corrupt their own Round 2 `SignatureShare` bytes (bit-flips or arbitrary scalars), or attempt aggregation with fewer than $t$ shares.
- **Concurrent Interleaving:** Can trigger overlapping signing sessions concurrently to probe for nonce-table races or accidental reuse.
- **Explicit Limits:** Attacker controls strictly fewer than $t$ honest shares (compromising $\ge t$ shares breaks any $t$-of-$n$ threshold scheme by definition) and cannot break RFC 9591 FROST unforgeability assumptions.

### 2.4 Threat Scenarios & Mapped Hypotheses

| Threat ID | Hypothesis | Scenario & Failure Mode | Security Impact |
| :--- | :--- | :--- | :--- |
| **T-02.1** | **`H-002`** | **Round 1 Nonce Reuse / Session Replay:** A signer reuses a Round 1 `SigningNonces` pair across two distinct messages or commitment sets (either via duplicate `SessionId`, retry-after-error without invalidating the nonce, or concurrent state-machine race). | Algebraic recovery of the participant's secret share $s_i$ or existential forgery of group signatures. |
| **T-02.2** | **`H-003`** | **Coordinator Commitment-Set Substitution:** Between Round 1 and Round 2, a malicious coordinator replaces a participant's commitment in `SigningPackage` with a commitment from a different session or signer. | Invalid aggregation, silent signer misattribution, or binding-factor corruption if participants sign without checking their own commitment. |
| **T-02.3** | **`H-003`** | **Corrupted Partial Signature Share:** A Byzantine signer or network adversary flips bits in a Round 2 `SignatureShare` submitted to the aggregator. | Silent production of an invalid signature or unattributed denial of service if share verification / identifiable abort is bypassed. |
| **T-02.4** | **`H-003`** | **Sub-Threshold Signing & DKG View Divergence:** A coordinator attempts to run signing or aggregation with $< t$ participants (e.g., 1-of-3), or DKG participants complete `part3` with inconsistent group verifying keys. | Unauthorized unilateral signing (if threshold checks are skipped) or permanent custody key split/loss. |
| **T-02.5** | **`H-010`** | **Unlogged Signing Attempts & Aborts:** Failed, replayed, or aborted MPC sessions leave no correlation-ID-linked record in the tamper-evident audit bus. | Active probing or rogue-coordinator misbehavior goes undetected during reconciliation. |

### 2.5 Security Invariants
- **`INV-02.1` (Strict Consume-on-Sign Single-Use Nonces):** `round1_commit` rejects any `SessionId` already present in `active_nonces` or `consumed_sessions` (`FrostError::DuplicateSessionId`). `round2_sign_participant` atomically removes the nonce from `active_nonces` and inserts `session_id` into `consumed_sessions` **before** checking the package or computing the share, guaranteeing the nonce can never be reused even after an error (`FrostError::NonceAlreadyConsumedOrMissing`).
- **`INV-02.2` (Local Commitment Verification):** Before calling `frost::round2::sign`, each participant asserts that `signing_package.signing_commitment(&participant)` exactly equals its locally recorded Round 1 commitment (`FrostError::CommitmentMismatch`).
- **`INV-02.3` (Identifiable Abort & Group Verification):** `aggregate_and_verify` enforces `signature_shares.len() >= min_signers`, delegates share verification and aggregation to reviewed `frost_ed25519::aggregate`, and verifies the resulting group signature against `pubkey_package.verifying_key()`.
- **`INV-02.4` (Threshold & DKG Consensus):** `new_dkg` requires `min_signers >= 2` and `max_signers >= min_signers`, and asserts every participant derives the identical group verifying key after `dkg::part3`.

### 2.6 Automated Lab Verification Mapping
- **`lab/crates/crypto-harness`** ([`src/frost_signer.rs`](../lab/crates/crypto-harness/src/frost_signer.rs)):
  - `FrostCustodyCluster::{new_dkg, round1_commit, round2_sign_participant, aggregate_and_verify, sign_message}` built on reviewed Zcash Foundation `frost-ed25519` (RFC 9591).
  - `run_frost_security_suite(seed)` & test `frost_2_of_3_positive_and_negative_invariants_hold`:
    1. Synthetic 2-of-3 DKG + end-to-end signing & verification (`dkg_succeeded`, `threshold_sign_verified`).
    2. Nonce reuse rejection across `message-A` / `message-B` (`nonce_reuse_rejected`, **`H-002`**).
    3. Cross-session commitment substitution rejection (`commitment_tampering_rejected`, **`H-003`**).
    4. Bit-flipped `SignatureShare` rejection (`corrupted_share_rejected`, **`H-003`**).
    5. Sub-threshold 1-of-3 rejection (`sub_threshold_rejected`).
  - Test `frost_duplicate_session_id_is_rejected` — proves duplicate session IDs cannot re-enter Round 1 (**`H-002`**).
- **`lab/crates/evidence-reporter`** ([`src/main.rs`](../lab/crates/evidence-reporter/src/main.rs)):
  - Captures `FrostRunSummary` into `reports/gcex-001-evidence.{json,md}` with explicit deterministic `ChaCha20Rng` seed.

---

## 3. GCEX-03 — Wallet & Custody Authorization Infrastructure

### 3.1 Assets Protected
- **Custody Signing Gatekeeper:** Enforcement that no FROST signature is ever produced unless an intent satisfies allowlist, replay, velocity-cap, and $m$-of-$n$ approver quorum policies.
- **Destination Allowlist & Velocity Budget:** Integrity of `allowed_destinations` and the rolling-window `velocity_cap_atomic` limit preventing rapid treasury drain.
- **Canonical Intent-to-Signature Binding:** Strict 1-to-1 bijection between the ledger-approved `WithdrawalIntent` fields and the SHA-256 digest signed by the MPC cluster.
- **Custody Audit Lineage:** Tamper-evident correlation between withdrawal request, ledger escrow lock, individual approver votes, policy rejections, and final FROST signature receipt.

### 3.2 Trust Boundaries
- **TB-03.1 (Exchange API / Requester -> Policy Engine):** Untrusted or compromised API callers submitting `WithdrawalIntent` payloads to `/v1/withdrawals`.
- **TB-03.2 (Approver Plane -> Policy State Machine):** Multiple distinct approver principals submitting votes to `/v1/withdrawals/{intent_id}/approve`; assumes up to $m - 1$ approvers may be compromised or act erroneously.
- **TB-03.3 (Policy Engine -> MPC Signer):** Serialization boundary converting structured `WithdrawalIntent` fields into `canonical_bytes()` -> SHA-256 `digest()` -> `FrostCustodyCluster::sign_message`.
- **TB-03.4 (Policy Engine -> Ledger & Audit Bus):** Coupling between policy admission, `UserLiability -> Escrow` ledger locking, and `InMemoryAuditBus` / `RedisAuditBus` logging.

### 3.3 Attacker Capabilities
- **Concurrency & Race Injection:** Can dispatch bursts of parallel withdrawal intents attempting to bypass per-window velocity limits through check-then-act (TOCTOU) races.
- **Replay & State-Machine Abuse:** Can replay identical `intent_id` or `(account_id, nonce)` pairs, submit duplicate approvals from one compromised approver, vote with an unauthorized approver identity, invoke signing while `Pending`, or re-trigger signing after `Signed`.
- **Serialization / Parser Injection:** Can supply adversarially crafted strings in `intent_id`, `account_id`, `asset`, or `destination` (e.g., shifting characters across adjacent fields such as `("ab", "c")` vs. `("a", "bc")` or injecting delimiters) to induce digest collisions.
- **Policy Boundary Probing:** Can request withdrawals to non-allowlisted addresses or with zero/negative `amount_atomic`.

### 3.4 Threat Scenarios & Mapped Hypotheses

| Threat ID | Hypothesis | Scenario & Failure Mode | Security Impact |
| :--- | :--- | :--- | :--- |
| **T-03.1** | **`H-004`** | **Velocity-Cap TOCTOU Race:** Concurrent withdrawal submissions evaluate remaining rolling-window capacity simultaneously before either reserves quota, allowing total authorized outflows to exceed `velocity_cap_atomic`. | Rapid hot/warm wallet drain beyond configured risk limits. |
| **T-03.2** | **`H-004`** | **Quorum Forgery, Duplicate Voting & Replay:** One compromised approver submits two votes to reach `min_approvals = 2`, an unauthorized user votes, signing fires prior to quorum, or a previously signed intent is replayed for a second signature. | Unilateral or duplicate custody signing bypassing multi-party governance. |
| **T-03.3** | **`H-009`** | **Canonical Serialization Collision / Field-Delimiter Injection:** Ambiguous serialization of `WithdrawalIntent` allows two semantically different intents (different account, amount, or destination) to hash to the same signing digest. | MPC cluster signs a digest that validates a maliciously reinterpreted withdrawal intent. |
| **T-03.4** | **`H-004`** | **Allowlist Bypass or Non-Positive Amount Manipulation:** Requests targeting unapproved destinations or supplying `amount_atomic <= 0` attempt to divert funds or inflate remaining velocity quota via negative summation. | Unauthorized outflow destination or negative-amount quota corruption. |
| **T-03.5** | **`H-010`** | **Audit-Trail Discontinuity:** Policy rejections, approval votes, or signing receipts are dropped or lack shared `correlation_id` values linking them to ledger escrow entries. | Silent authorization anomalies or unattributed signing attempts. |

### 3.5 Security Invariants
- **`INV-03.1` (Atomic Admission, Allowlist & Replay Prevention):** `SigningPolicyEngine::submit_intent` enforces `amount_atomic > 0`, membership in `allowed_destinations`, global uniqueness of `intent_id` and `(account_id, nonce)`, and atomic rolling-window velocity pruning + quota reservation under exclusive state synchronization.
- **`INV-03.2` (Distinct Authorized Quorum & Strict State Machine):** `approve_intent` requires membership in `authorized_approvers`, `status == IntentStatus::Pending`, and distinct approver identity (`BTreeSet` rejecting duplicates via `PolicyError::DuplicateApproval`). `sign_approved_intent` requires `status == IntentStatus::Approved` and transitions strictly once to `IntentStatus::Signed`.
- **`INV-03.3` (Injective Domain-Separated Canonical Serialization — `H-009`):** `WithdrawalIntent::canonical_bytes()` encodes fixed domain tag `GCEX-V1-WITHDRAWAL-INTENT`, `u32` big-endian length-prefixed UTF-8 bytes for `intent_id`, `account_id`, `asset`, and `destination`, and fixed big-endian integers for `amount_atomic: i128` and `nonce: u64`. Distinct intents produce distinct canonical byte strings and SHA-256 digests.
- **`INV-03.4` (1-to-1 FROST Binding & Linked Audit Trail — `H-010`):** Every `SignedWithdrawalReceipt` binds `intent_digest_hex` to a verified FROST signature for session `intent-{intent_id}`, and every policy rejection, request, approval vote, and signing event appends a correlation-ID-linked, SHA-256 hash-chained audit record.

### 3.6 Automated Lab Verification Mapping
- **`lab/crates/signing-policy`** ([`src/lib.rs`](../lab/crates/signing-policy/src/lib.rs)):
  - `WithdrawalIntent::{canonical_bytes, digest, digest_hex}` and `SigningPolicyEngine::{submit_intent, approve_intent, sign_approved_intent}`.
  - Test `canonical_serialization_prevents_delimiter_collision` — verifies `("ab", "c")` vs. `("a", "bc")` produces distinct canonical bytes and digests (**`H-009`**).
  - Test `quorum_velocity_allowlist_and_frost_binding_work_end_to_end` — verifies allowlist rejection, velocity cap enforcement, pre-quorum signing rejection, duplicate approval rejection, 2-of-3 quorum completion, FROST verification, and post-sign replay rejection (**`H-004`**).
- **`lab/crates/invariant-checker`** ([`src/lib.rs`](../lab/crates/invariant-checker/src/lib.rs)):
  - `proptest_canonical_intent_bijection` — `proptest` property test proving injectivity across arbitrary distinct `(intent_id, account_id)` pairs (**`H-009`**).
  - `run_deterministic_invariant_simulation` & test `deterministic_end_to_end_simulation_is_green` — verifies `velocity_cap_enforced`, `frost_authorization_binding_verified`, and `audit_chain_valid` across randomized interleaved operations (**`H-004`**, **`H-009`**, **`H-010`**).
- **`lab/crates/exchange-api`** ([`src/lib.rs`](../lab/crates/exchange-api/src/lib.rs)):
  - Test `full_vertical_slice_deposit_withdrawal_quorum_frost_and_audit` — exercises `/v1/withdrawals`, `/v1/withdrawals/{intent_id}/approve`, FROST signature verification, and `/v1/ledger/invariants`.
- **`lab/crates/ledger`** ([`migrations/0001_init.sql`](../lab/crates/ledger/migrations/0001_init.sql)):
  - Database schema invariants on `withdrawal_intents`: `CHECK (amount_atomic > 0)`, `CHECK (status IN ('Pending', 'Approved', 'Signed', 'BroadcastSimulated', 'Rejected'))`, and `UNIQUE (account_id, nonce)`.

---

## 4. GCEX-05 — Double-Entry Ledger & Financial Consistency

### 4.1 Assets Protected
- **Financial Solvency & Value Conservation:** Exact double-entry invariant $\sum \text{debits} = \sum \text{credits}$ across all synthetic `SystemOmnibus`, `Escrow`, and `UserLiability` accounts, with zero floating-point rounding drift.
- **User Balance Integrity:** Strict non-negativity of every `UserLiability` and `Escrow` account under arbitrarily interleaved transfers, deposits, and withdrawal escrow locks.
- **Exactly-Once Posting Semantics:** Idempotent retry safety preventing double-credited deposits or double-debited withdrawals.
- **Tamper-Evident Financial Audit History:** Immutable, hash-chained, correlation-ID-linked event log enabling deterministic forensic verification (`GCEX-10`).

### 4.2 Trust Boundaries
- **TB-05.1 (API / Callers -> Ledger Engine):** External or upstream services submitting `Posting` batches, `idempotency_key`s, and `correlation_id`s to `InMemoryLedger::post_entry` or `PostgresLedger::post_entry`.
- **TB-05.2 (Concurrent Transactions -> PostgreSQL ACID & Row-Locking Layer):** Multiple async workers contending for overlapping account rows (`accounts`, `journal_entries`, `postings`, `idempotency_keys`) inside PostgreSQL 16 transactions.
- **TB-05.3 (Ledger Commits -> Event/Audit Bus):** Boundary between ledger postings and `InMemoryAuditBus` / `RedisAuditBus` (`XADD` Redis Streams) where log tampering, truncation, or missing correlation IDs could obscure state transitions.

### 4.3 Attacker Capabilities
- **Concurrent Race & Deadlock Triggering:** Can fire parallel transfers and withdrawal locks touching the same accounts in cyclic orders (`A -> B` concurrently with `B -> A`) to probe for lost updates, negative balances, or database deadlocks.
- **Idempotency Abuse:** Can replay identical requests concurrently or reuse an already-committed `idempotency_key` with altered posting amounts or destination accounts.
- **Malformed Journal Injection:** Can submit unbalanced postings ($\sum \neq 0$), single-leg or zero-amount postings, cross-asset postings (e.g., debiting `SYN_BTC` and crediting another asset in one journal entry), or extreme amounts near `i64::MAX` / `i128::MAX` to provoke integer overflow/underflow.
- **Audit-Log Tampering:** Can attempt to alter a historical `payload_json`, reorder sequence numbers, or omit events in the audit log (`H-010`).

### 4.4 Threat Scenarios & Mapped Hypotheses

| Threat ID | Hypothesis | Scenario & Failure Mode | Security Impact |
| :--- | :--- | :--- | :--- |
| **T-05.1** | **`H-005`** | **Concurrent Overdraft / Double-Spend Race:** Two concurrent debits against a `UserLiability` account evaluate balance sufficiency before either commits, driving the user balance negative and creating unbacked value. | Direct exchange insolvency; user withdraws or transfers funds they do not possess. |
| **T-05.2** | **`H-005`** | **Cyclic Lock-Order Deadlock or Partial Commit:** Multi-account transactions acquire row locks in caller-supplied order rather than canonical order, causing deadlocks or partial updates if atomicity is mishandled. | Service availability degradation or split-brain account balances. |
| **T-05.3** | **`H-005`** | **Idempotency Replay or Key-Collision Substitution:** Network retries double-credit a deposit, or an adversary reuses a committed `idempotency_key` with different postings to silently hijack or corrupt a transaction. | Double-credited balances or silent payload substitution. |
| **T-05.4** | **`H-005`** | **Unbalanced Entry, Mixed-Asset Entry, or Arithmetic Overflow:** Posting legs do not sum to zero, mix distinct assets in one journal entry, or overflow integer arithmetic (`i64`/`i128`). | Violation of conservation of value ($\sum \text{debits} \neq \sum \text{credits}$) or cross-asset value fabrication. |
| **T-05.5** | **`H-010`** | **Audit-Chain Tampering or Missing Correlation IDs:** Historical ledger/signing events are modified or truncated, or events omit correlation IDs linking API, ledger, and MPC signing. | Undetected post-hoc manipulation and broken end-to-end reconciliation. |

### 4.5 Security Invariants
- **`INV-05.1` (Zero-Sum Conservation & Single-Asset Isolation):** Every `JournalEntry` must contain at least 2 non-zero postings summing strictly to `0` (`validate_postings_shape`) using `checked_add`, and all referenced accounts must share the identical `asset` (`LedgerError::MixedAssets`). Across the full ledger state, both $\sum \text{accounts.balance\_atomic} = 0$ and $\sum \text{postings.amount\_atomic} = 0$.
- **`INV-05.2` (Strict Non-Negativity of Liability & Escrow Accounts):** Every `UserLiability` and `Escrow` account maintains `balance_atomic >= 0` at all times—enforced pre-mutation in Rust (`checked_add` + `AccountKind::requires_non_negative()`) and redundantly in PostgreSQL (`CHECK (kind = 'SystemOmnibus' OR balance_atomic >= 0)`). Only `SystemOmnibus` counter-accounts may hold negative net balances representing external inflows.
- **`INV-05.3` (Deterministic Lock Ordering & ACID Atomicity):** `PostgresLedger::post_entry` aggregates per-account deltas in sorted `BTreeMap` order and locks rows via `SELECT ... WHERE account_id = ANY($1) ORDER BY account_id FOR UPDATE` within a single transaction, eliminating cyclic deadlocks and partial commits. All monetary math uses exact integer atomic units (`i128` in Rust, `BIGINT` in PostgreSQL)—zero floating point.
- **`INV-05.4` (Hash-Verified Idempotency):** `compute_postings_hash` canonicalizes postings (sorted by `(account_id, amount_atomic)`, length-prefixed SHA-256). Replaying an `idempotency_key` with a matching `payload_hash` returns the original `JournalEntry` without mutating balances; reusing the key with a differing `payload_hash` returns `LedgerError::IdempotencyConflict`.
- **`INV-05.5` (Tamper-Evident Hash-Chained Audit Continuity — `H-010`):** Every ledger and custody event is appended to `InMemoryAuditBus` / `RedisAuditBus` with monotonic `seq`, `correlation_id`, domain separator `GCEX-V1-AUDIT-CHAIN`, and SHA-256 chaining (`prev_hash` -> `entry_hash` from `GENESIS_HASH`). Any payload edit, deletion, or reordering fails `verify_audit_chain`.

### 4.6 Automated Lab Verification Mapping
- **`lab/crates/ledger`** ([`src/lib.rs`](../lab/crates/ledger/src/lib.rs), [`migrations/0001_init.sql`](../lab/crates/ledger/migrations/0001_init.sql)):
  - `InMemoryLedger`, `PostgresLedger`, `InMemoryAuditBus`, `RedisAuditBus`, `verify_audit_chain`.
  - Test `in_memory_ledger_enforces_conservation_non_negativity_and_idempotency` — verifies balanced deposits, idempotent replay no-op, overdraft rejection (`InsufficientBalance`), unbalanced entry rejection (`UnbalancedEntry`), and `LedgerInvariantReport::is_green()` (**`H-005`**).
  - Test `audit_chain_detects_tampering` — mutates `payload_json` on a recorded event and asserts `verify_audit_chain` returns `false` (**`H-010`**).
  - Integration test `live_postgres_and_redis_integration` — exercises PostgreSQL 16 migrations/constraints (`0001_init.sql`), `ORDER BY account_id FOR UPDATE` posting, `PostgresLedger::verify_invariants`, and `RedisAuditBus` `XADD` Streams on localhost (`127.0.0.1`).
- **`lab/crates/invariant-checker`** ([`src/lib.rs`](../lab/crates/invariant-checker/src/lib.rs)):
  - `proptest_ledger_conservation_and_non_negativity` — `proptest` suite generating arbitrary sequences of deposits, transfers, and duplicate-deposit replays, asserting `LedgerInvariantReport::is_green()` after every single step (**`H-005`**).
  - `run_deterministic_invariant_simulation` & test `deterministic_end_to_end_simulation_is_green` — verifies conservation, non-negativity, idempotency, velocity cap, FROST binding, and audit-chain integrity end-to-end.
- **`lab/crates/exchange-api`** ([`src/lib.rs`](../lab/crates/exchange-api/src/lib.rs)) & **`lab/crates/evidence-reporter`** ([`src/main.rs`](../lab/crates/evidence-reporter/src/main.rs)):
  - Live invariant endpoint `GET /v1/ledger/invariants` and deterministic evidence reporting in `reports/gcex-001-evidence.{json,md}`.

---

## 5. Hypothesis-to-Verification Traceability Matrix

| Hypothesis | Domain | Threat ID(s) | Invariant(s) | Lab Crate & Exact Verification Entry Points |
| :--- | :--- | :--- | :--- | :--- |
| **`H-001`** | `GCEX-01` | `T-01.1`, `T-01.2`, `T-01.3` | `INV-01.1`..`INV-01.4` | `lab/crates/crypto-harness`: `wycheproof_ed25519_all_vectors_pass`, `wycheproof_ecdsa_secp256k1_all_vectors_pass`, `k256_strict_mode_rejects_high_s_malleable_wycheproof_vector` |
| **`H-002`** | `GCEX-02` | `T-02.1` | `INV-02.1` | `lab/crates/crypto-harness`: `run_frost_security_suite` (`nonce_reuse_rejected`), `frost_duplicate_session_id_is_rejected` |
| **`H-003`** | `GCEX-02` | `T-02.2`, `T-02.3`, `T-02.4` | `INV-02.2`, `INV-02.3`, `INV-02.4` | `lab/crates/crypto-harness`: `run_frost_security_suite` (`commitment_tampering_rejected`, `corrupted_share_rejected`, `sub_threshold_rejected`) |
| **`H-004`** | `GCEX-03` | `T-03.1`, `T-03.2`, `T-03.4` | `INV-03.1`, `INV-03.2` | `lab/crates/signing-policy`: `quorum_velocity_allowlist_and_frost_binding_work_end_to_end`; `lab/crates/invariant-checker`: `deterministic_end_to_end_simulation_is_green`; `lab/crates/exchange-api`: `full_vertical_slice_deposit_withdrawal_quorum_frost_and_audit` |
| **`H-005`** | `GCEX-05` | `T-05.1`..`T-05.4` | `INV-05.1`..`INV-05.4` | `lab/crates/ledger`: `in_memory_ledger_enforces_conservation_non_negativity_and_idempotency`, `live_postgres_and_redis_integration`; `lab/crates/invariant-checker`: `proptest_ledger_conservation_and_non_negativity` |
| **`H-009`** | `GCEX-03` | `T-03.3` | `INV-03.3`, `INV-03.4` | `lab/crates/signing-policy`: `canonical_serialization_prevents_delimiter_collision`; `lab/crates/invariant-checker`: `proptest_canonical_intent_bijection`, `deterministic_end_to_end_simulation_is_green` |
| **`H-010`** | `GCEX-10` *(cross-cutting)* | `T-02.5`, `T-03.5`, `T-05.5` | `INV-03.4`, `INV-05.5` | `lab/crates/ledger`: `audit_chain_detects_tampering`, `verify_audit_chain`; `lab/crates/exchange-api`: `full_vertical_slice_deposit_withdrawal_quorum_frost_and_audit`; `lab/crates/evidence-reporter`: `reports/gcex-001-evidence.{json,md}` |

### Reproducible Verification Commands (Python-Free)
```bash
# Run all deterministic unit, Wycheproof, FROST, ledger, API, and proptest suites
cd lab && cargo test --workspace

# Generate deterministic JSON + Markdown evidence bundle in reports/
cd lab && cargo run -p evidence-reporter -- --seed 20261214 --output-dir ../reports

# Optional: Run live localhost PostgreSQL 16 + Redis 7 integration test
cd lab && docker compose up -d && cargo test -p ledger live_postgres_and_redis_integration -- --ignored
```

---

## 6. Out-of-Scope & Responsible Research Guardrails
Per [`SECURITY.md`](../SECURITY.md) and [`GOVERNANCE.md`](../GOVERNANCE.md):
- **Strictly Synthetic & Air-Gapped:** Never bind laboratory services to non-loopback interfaces, mainnet RPCs, live exchanges, or real key material.
- **No Custom Production Cryptography:** All cryptographic research builds on audited specifications (RFC 9591 FROST, Wycheproof, `ed25519-dalek`, `k256`, `libsecp256k1`).
- **Private Findings Handling:** Any real-world vulnerability identified in an external open-source library or authorized VDP/bug-bounty target MUST be stored exclusively in gitignored `findings-private/` and disclosed responsibly via [`reports/VULNERABILITY_REPORT_TEMPLATE.md`](../reports/VULNERABILITY_REPORT_TEMPLATE.md).
