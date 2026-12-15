# GC-Exchange TLA+ Formal Specifications

Lightweight formal state-machine specifications for Phase 6 of [`DAYS_91_180_ROADMAP.md`](../DAYS_91_180_ROADMAP.md), modeling the threshold-signing nonce lifecycle (`H-002`, `H-003`) and blockchain shallow-reorg deposit finality engine (`H-008`).

## Files

| File | Purpose |
| :--- | :--- |
| [`FrostNonceStateMachine.tla`](FrostNonceStateMachine.tla) | TLA+ specification of `2-of-3` FROST threshold signing under Byzantine coordinator/network behavior |
| [`FrostNonceStateMachine.cfg`](FrostNonceStateMachine.cfg) | TLC finite model configuration (`Participants = {p1, p2, p3}`, `Threshold = 2`, `Sessions = {s1, s2}`, `Messages = {m1, m2}`) |
| [`ChainFinalityReorg.tla`](ChainFinalityReorg.tla) | TLA+ specification of `FinalityTracker` under shallow reorganizations and duplicate notifications |
| [`ChainFinalityReorg.cfg`](ChainFinalityReorg.cfg) | TLC finite model configuration (`FinalityConfirmations = 2`, `MaxHeight = 4`, `Deposits = {d1, d2}`) |

---

## 1. Modeled State Spaces

### 1.1 `FrostNonceStateMachine`

Models a post-DKG `t-of-n` (`2-of-3`) FROST custody cluster interacting with an untrusted coordinator and asynchronous network:

- **State variables:**
  - `active_nonces`: per-participant map from `Sessions` to active Round-1 commitment (`[signer, session]`) or `"NONE"`.
  - `consumed_sessions`: per-participant set of permanently consumed `SessionId`s.
  - `published_comms`: network pool of Round-1 commitments observed by the coordinator (can be dropped or re-used across sessions).
  - `issued_shares`: set of Round-2 partial signature shares, each bound to `(signer, session, message, comms)`.
  - `signed_sessions`: set of verified group signatures produced by `AggregateAndVerify`.
  - `sign_count`: ghost counter per `(participant, session)` proving single-use nonce consumption.
- **Byzantine & network behaviors modeled:**
  - Message drop (`ByzantineDropCommitment`, subset selection of shares during aggregation).
  - Message reordering across participants and interleaved sessions (`s1`, `s2`).
  - Round-2 replay after nonce consumption (`Round2ReplayRejected`).
  - Cross-session / forged commitment substitution against a participant (`Round2CommitmentMismatch`) or against peer signers in `SigningPackage` (`Round2SignParticipant` with `bad_q`).
  - Message equivocation (`m1` vs. `m2` within the same session).
  - Sub-threshold Round-1 / aggregation attempts and corrupted share injection (`Round1Rejected`, `AggregateRejected`).

### 1.2 `ChainFinalityReorg`

Models `FinalityTracker` backed by double-entry `InMemoryLedger` accounting under arbitrary shallow forks and duplicate event delivery:

- **State variables:**
  - `canonical_chain`: contiguous sequence of canonical blocks (`height = 1..MaxHeight`, `hash = <<height, branch>>`, `deposits`).
  - `finalized_height`: highest finalized block height (`0` represents `Option::None`).
  - `finalized_chain`: ghost append-only sequence of blocks once finalized.
  - `records`: state of each `(deposit, block_hash)` key (`"UNSEEN"`, `"PendingConfirmation"`, `"Finalized"`, `"QuarantinedOnReorg"`).
  - `finalized_txouts`: map from unique deposit `(txid, vout)` to the `block_hash` where it finalized (or `"NONE"`).
  - `seen_block_hashes`: set of all previously ingested block hashes (rejecting conflicting/reused hashes).
  - `credited_keys`: ghost set of `(deposit, block_hash)` keys credited to `ledger_balance`.
  - `ledger_balance` / `omnibus_debited`: user liability balance and matching `SystemOmnibus` debit magnitude.
  - `duplicate_credits_prevented`: bounded counter (capped at `MaxDupCap = 2` for finite state-space exploration) tracking ignored duplicates.
- **Adversarial & edge-case behaviors modeled:**
  - Shallow forks replacing unfinalized suffixes up to depth `FinalityConfirmations` (`ApplyForkChain`), quarantining orphaned `PendingConfirmation` deposits and permitting re-mined deposits on the winning fork to finalize once.
  - Deep reorg attempts targeting `<= finalized_height` or `depth > FinalityConfirmations` (`DeepReorgRejected`).
  - Duplicate block notifications (`DuplicateBlockNotification`) and explicit deposit re-notifications (`NotifyDeposit`).
  - Duplicate `(txid, vout)` appearances across multiple unfinalized blocks or after finality (`AdvanceFinalityStep`).

---

## 2. Invariant-to-Rust Traceability

### 2.1 FROST Threshold Custody (`FrostNonceStateMachine.tla`)

| TLA+ Invariant / Property | Rust Crate & Symbols | Security Property |
| :--- | :--- | :--- |
| `NoNonceReuse` | [`frost_signer.rs`](../../lab/crates/crypto-harness/src/frost_signer.rs) (`ParticipantState::active_nonces`, `ParticipantState::consumed_sessions`, `FrostCustodyCluster::round1_commit`, `FrostCustodyCluster::round2_sign_participant`, `FrostError::NonceAlreadyConsumedOrMissing`, `FrostError::DuplicateSessionId`) and [`frost_secp256k1_signer.rs`](../../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs) (`FrostSecp256k1Cluster::round1_commit`, `FrostSecp256k1Cluster::round2_sign_participant`) | **H-002:** Each `(participant, session)` nonce can be signed with at most once (`sign_count[p][s] <= 1`); `round2_sign_participant` removes `active_nonces` and inserts `session_id` into `consumed_sessions` before commitment/signing checks. |
| `ConsumedMonotonicity` | `ParticipantState::consumed_sessions` in [`frost_signer.rs`](../../lab/crates/crypto-harness/src/frost_signer.rs) and [`frost_secp256k1_signer.rs`](../../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs) | **H-002:** `consumed_sessions[p]` is append-only across all state transitions (`consumed_sessions[p] \subseteq consumed_sessions'[p]`). |
| `CommitmentBindingSafety` | `round2_sign_participant` (`signing_package.signing_commitment(&participant) != Some(expected_comm)` -> `FrostError::CommitmentMismatch` / `FrostError::Protocol`) and `aggregate_and_verify` (`frost::aggregate`, `verifying_key().verify(...)`) in [`frost_signer.rs`](../../lab/crates/crypto-harness/src/frost_signer.rs) and [`frost_secp256k1_signer.rs`](../../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs) | **H-003:** Tampered commitments cannot yield a valid partial signature share for that participant, and no aggregated signature can verify unless all shares and package commitments match the exact Round-1 commitments for that session and message. |
| `NoSubThresholdSignature` | `round1_commit` and `aggregate_and_verify` (`signature_shares.len() < usize::from(self.min_signers)` -> `FrostError::SubThreshold`) in [`frost_signer.rs`](../../lab/crates/crypto-harness/src/frost_signer.rs) and [`frost_secp256k1_signer.rs`](../../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs) | Every entry in `signed_sessions` has `Cardinality(sig.signers) >= Threshold`. |

### 2.2 Chain Finality & Shallow Reorg (`ChainFinalityReorg.tla`)

| TLA+ Invariant | Rust Crate & Symbols | Security Property |
| :--- | :--- | :--- |
| `ExactlyOnceCredit` | [`chain-finality/src/lib.rs`](../../lab/crates/chain-finality/src/lib.rs) (`FinalityTracker::finalized_txouts`, `FinalityTracker::records`, `FinalityTracker::advance_finality`, `FinalityTracker::ingest_canonical_block`, `FinalityTracker::notify_deposit`, `InMemoryLedger::post_entry`) | **H-008:** Each unique `(txid, vout)` is credited to `ledger_balance` at most once (`ledger_balance` equals the sum of unique finalized deposits and matches `omnibus_debited` for double-entry conservation). |
| `NoFinalizedReorg` | `FinalityTracker::finalized_height`, `FinalityTracker::canonical_chain`, `FinalityTracker::apply_fork_chain`, `ChainError::DeepReorgRejected` in [`chain-finality/src/lib.rs`](../../lab/crates/chain-finality/src/lib.rs) | Once a height reaches `confirmations >= finality_confirmations` (`tip_height - blk.height + 1 >= finality_confirmations`), no subsequent reorg can orphan, replace, or revert it. |
| `QuarantineSafety` | `DepositState::QuarantinedOnReorg`, `FinalityTracker::apply_fork_chain` (`split_idx..` drain loop) in [`chain-finality/src/lib.rs`](../../lab/crates/chain-finality/src/lib.rs) | Orphaned `PendingConfirmation` deposits transition to `QuarantinedOnReorg`, are removed from `canonical_chain`, and never credit user balances. |
| `NonNegativeBalances` | `InMemoryLedger` (`UserLiability` accounts) and `FinalityTracker::validate_block_deposits` (`ChainError::InvalidDepositAmount` for `amount_atomic <= 0`) in [`chain-finality/src/lib.rs`](../../lab/crates/chain-finality/src/lib.rs) | User balances remain `>= 0` across all block, fork, and duplicate notification transitions. |

---

## 3. Running TLC Model Checks

Download [`tla2tools.jar`](https://github.com/tlaplus/tlaplus/releases) (TLA+2 tools, requires Java 11+) and run from `GC-Exchange/docs/formal/`:

```bash
# 1. Verify FROST 2-of-3 nonce single-use & commitment binding invariants (H-002, H-003)
java -cp tla2tools.jar tlc2.TLC -workers auto -config FrostNonceStateMachine.cfg FrostNonceStateMachine.tla

# 2. Verify ChainFinalityReorg shallow-reorg & exactly-once deposit crediting invariants (H-008)
java -cp tla2tools.jar tlc2.TLC -workers auto -config ChainFinalityReorg.cfg ChainFinalityReorg.tla
```

*(Optionally pass `-deadlock` if you do not want TLC to flag terminal states once finite `Sessions` / `MaxHeight` are exhausted; alternatively, both specs include stuttering/rejected transitions via `[Next]_vars` and `UNCHANGED vars`.)*
