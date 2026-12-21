---- MODULE ChainFinalityReorg ----
(*
 * TLA+ Formal Specification of FinalityTracker (Shallow Reorg & Deposit Finality Engine)
 *
 * Maps 1:1 to:
 *   - lab/crates/chain-finality/src/lib.rs (FinalityTracker, DepositState, SyntheticBlock)
 *
 * Models canonical block ingestion, shallow chain reorganizations up to depth
 * FinalityConfirmations, rejection of deep reorgs touching finalized_height,
 * explicit notify_deposit notifications, and duplicate block / txout notifications.
 *
 * Security Invariants:
 *   - H-008 (ExactlyOnceCredit, NoFinalizedReorg, QuarantineSafety, NonNegativeBalances)
 *)

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    FinalityConfirmations,  \* Required confirmations for finality (>= 1), e.g. 2
    MaxHeight,              \* Bounded chain height for finite model checking, e.g. 4
    Deposits                \* Finite set of unique (txid, vout) deposit outputs, e.g. {d1, d2}

ASSUME
    /\ FinalityConfirmations \in Nat
    /\ FinalityConfirmations >= 1
    /\ MaxHeight \in Nat
    /\ MaxHeight >= FinalityConfirmations
    /\ IsFiniteSet(Deposits)

VARIABLES
    canonical_chain,            \* Seq(BlockRecord): current canonical chain of blocks
    finalized_height,           \* 0..MaxHeight (0 represents Option::None in Rust)
    finalized_chain,            \* Ghost Seq(BlockRecord): append-only prefix of finalized blocks
    records,                    \* [DepositKeys -> DepositStates]: DepositRecord state per (txout, block_hash)
    finalized_txouts,           \* [Deposits -> BlockHashes \cup {NoHash}]: FinalityTracker.finalized_txouts
    seen_block_hashes,          \* SUBSET BlockHashes: FinalityTracker.seen_block_hashes
    credited_keys,              \* SUBSET DepositKeys: ghost set of keys credited in InMemoryLedger
    ledger_balance,             \* Nat: aggregate user liability balance in InMemoryLedger
    omnibus_debited,            \* Nat: magnitude of SystemOmnibus debit (double-entry conservation)
    duplicate_credits_prevented \* 0..MaxDupCap: bounded counter for duplicate notifications ignored

vars == <<canonical_chain, finalized_height, finalized_chain, records, finalized_txouts,
          seen_block_hashes, credited_keys, ledger_balance, omnibus_debited,
          duplicate_credits_prevented>>

-----------------------------------------------------------------------------
(* Value Domains & Helpers *)

BranchIds == 1..2
MaxDupCap == 1

NoHash == <<0, 0>>
BlockHashes == (1..MaxHeight) \X BranchIds
DepositKeys == Deposits \X BlockHashes
DepositStates == {"UNSEEN", "PendingConfirmation", "Finalized", "QuarantinedOnReorg"}

BlockRecords == [height : 1..MaxHeight, hash : BlockHashes, deposits : SUBSET Deposits]

\* Positive atomic deposit amount per (txid, vout).
DepositAmount(d) == 1

RECURSIVE SumAmounts(_)
SumAmounts(S) ==
    IF S = {} THEN 0
    ELSE LET d == CHOOSE x \in S : TRUE
         IN DepositAmount(d) + SumAmounts(S \ {d})

Max(a, b) == IF a >= b THEN a ELSE b
Min(a, b) == IF a <= b THEN a ELSE b

IncDup(c, delta) ==
    IF c + delta <= MaxDupCap THEN c + delta ELSE MaxDupCap

\* Ingest a single block's deposits into records (mirrors ingest_canonical_block lines 544-611).
\* Already-recorded keys or already-finalized txouts are ignored as duplicates.
IngestDeposits(deps, blk_hash, cur_recs, cur_fin_txouts) ==
    [k \in DepositKeys |->
        IF k[2] /= blk_hash \/ k[1] \notin deps THEN cur_recs[k]
        ELSE IF cur_recs[k] /= "UNSEEN" THEN cur_recs[k]
        ELSE IF cur_fin_txouts[k[1]] /= NoHash THEN cur_recs[k]
        ELSE "PendingConfirmation"]

CountIngestDups(deps, blk_hash, cur_recs, cur_fin_txouts) ==
    Cardinality({d \in deps : cur_recs[<<d, blk_hash>>] /= "UNSEEN" \/ cur_fin_txouts[d] /= NoHash})

\* Lowest height in 1..fh on chain that still has PendingConfirmation for deposit d.
FirstFinalizingHeight(d, chain, fh, recs) ==
    CHOOSE h \in 1..fh :
        /\ recs[<<d, chain[h].hash>>] = "PendingConfirmation"
        /\ \A h2 \in 1..fh : recs[<<d, chain[h2].hash>>] = "PendingConfirmation" => h <= h2

\* Compute new finalized height given tip height (confirmations = tip_h - h + 1 >= FinalityConfirmations).
NextFinalizedHeight(chain, cur_fh) ==
    IF Len(chain) >= FinalityConfirmations
    THEN Max(cur_fh, Len(chain) - FinalityConfirmations + 1)
    ELSE cur_fh

\* Apply advance_finality() transitions over (chain, recs, cur_fh, cur_fin_txouts, ...).
AdvanceFinalityStep(new_chain, post_ingest_recs, cur_fh, cur_fin_txouts, cur_fin_chain, cur_credited, cur_bal, cur_omni, cur_dup) ==
    LET new_fh == NextFinalizedHeight(new_chain, cur_fh)
        final_hashes == {new_chain[h].hash : h \in 1..new_fh}
        newly_final_deposits ==
            {d \in Deposits :
                /\ cur_fin_txouts[d] = NoHash
                /\ \E h \in 1..new_fh : post_ingest_recs[<<d, new_chain[h].hash>>] = "PendingConfirmation"}
        winning_key(d) == <<d, new_chain[FirstFinalizingHeight(d, new_chain, new_fh, post_ingest_recs)].hash>>
        new_credited_keys == {winning_key(d) : d \in newly_final_deposits}
        dropped_dup_keys ==
            {k \in DepositKeys :
                /\ post_ingest_recs[k] = "PendingConfirmation"
                /\ k[2] \in final_hashes
                /\ k \notin new_credited_keys}
        added_amount == SumAmounts(newly_final_deposits)
    IN
        /\ canonical_chain' = new_chain
        /\ finalized_height' = new_fh
        /\ finalized_chain' =
                IF new_fh > cur_fh
                THEN cur_fin_chain \o SubSeq(new_chain, cur_fh + 1, new_fh)
                ELSE cur_fin_chain
        /\ records' = [k \in DepositKeys |->
                IF k \in new_credited_keys THEN "Finalized"
                ELSE IF k \in dropped_dup_keys THEN "UNSEEN"
                ELSE post_ingest_recs[k]]
        /\ finalized_txouts' = [d \in Deposits |->
                IF d \in newly_final_deposits THEN winning_key(d)[2]
                ELSE cur_fin_txouts[d]]
        /\ credited_keys' = cur_credited \cup new_credited_keys
        /\ ledger_balance' = cur_bal + added_amount
        /\ omnibus_debited' = cur_omni + added_amount
        /\ duplicate_credits_prevented' = IncDup(cur_dup, Cardinality(dropped_dup_keys))

-----------------------------------------------------------------------------
(* Type Invariant *)

TypeOK ==
    /\ Len(canonical_chain) <= MaxHeight
    /\ \A i \in 1..Len(canonical_chain) :
            /\ canonical_chain[i] \in BlockRecords
            /\ canonical_chain[i].height = i
    /\ finalized_height \in 0..MaxHeight
    /\ Len(finalized_chain) = finalized_height
    /\ \A i \in 1..Len(finalized_chain) :
            /\ finalized_chain[i] \in BlockRecords
            /\ finalized_chain[i].height = i
    /\ records \in [DepositKeys -> DepositStates]
    /\ finalized_txouts \in [Deposits -> BlockHashes \cup {NoHash}]
    /\ seen_block_hashes \subseteq BlockHashes
    /\ credited_keys \subseteq DepositKeys
    /\ ledger_balance \in Nat
    /\ omnibus_debited \in Nat
    /\ duplicate_credits_prevented \in 0..MaxDupCap

-----------------------------------------------------------------------------
(* Initial State *)

Init ==
    /\ canonical_chain = <<>>
    /\ finalized_height = 0
    /\ finalized_chain = <<>>
    /\ records = [k \in DepositKeys |-> "UNSEEN"]
    /\ finalized_txouts = [d \in Deposits |-> NoHash]
    /\ seen_block_hashes = {}
    /\ credited_keys = {}
    /\ ledger_balance = 0
    /\ omnibus_debited = 0
    /\ duplicate_credits_prevented = 0

-----------------------------------------------------------------------------
(* State Transitions *)

\* FinalityTracker::apply_block(block): appends a fresh block at tip + 1 and advances finality.
ApplyBlock(branch, deps) ==
    /\ Len(canonical_chain) < MaxHeight
    /\ LET h == Len(canonical_chain) + 1
           blk_hash == <<h, branch>>
       IN /\ blk_hash \notin seen_block_hashes
          /\ LET blk == [height |-> h, hash |-> blk_hash, deposits |-> deps]
                 new_chain == Append(canonical_chain, blk)
                 post_recs == IngestDeposits(deps, blk_hash, records, finalized_txouts)
                 dups == CountIngestDups(deps, blk_hash, records, finalized_txouts)
             IN /\ seen_block_hashes' = seen_block_hashes \cup {blk_hash}
                /\ AdvanceFinalityStep(
                        new_chain, post_recs, finalized_height, finalized_txouts,
                        finalized_chain, credited_keys, ledger_balance, omnibus_debited,
                        IncDup(duplicate_credits_prevented, dups))

\* Idempotent duplicate block notification (apply_block lines 213-236).
DuplicateBlockNotification(i) ==
    /\ i \in 1..Len(canonical_chain)
    /\ LET blk == canonical_chain[i]
       IN /\ duplicate_credits_prevented' = IncDup(duplicate_credits_prevented, Cardinality(blk.deposits))
          /\ UNCHANGED <<canonical_chain, finalized_height, finalized_chain, records,
                         finalized_txouts, seen_block_hashes, credited_keys,
                         ledger_balance, omnibus_debited>>

\* FinalityTracker::apply_fork_chain(fork_blocks): shallow reorg replacing unfinalized
\* suffix canonical_chain[split_idx..Len(canonical_chain)] with a fresh fork suffix.
\* Rejects deep reorgs (split_idx <= finalized_height or orphaned_count > FinalityConfirmations).
ApplyForkChain(split_idx, fork_len, branch_seq, deps_seq) ==
    /\ Len(canonical_chain) >= 1
    /\ split_idx \in 1..Len(canonical_chain)
    /\ split_idx > finalized_height
    /\ (Len(canonical_chain) - split_idx + 1) <= FinalityConfirmations
    /\ fork_len \in 1..Min(MaxHeight - split_idx + 1, Len(canonical_chain) - split_idx + 1)
    /\ Len(branch_seq) = fork_len
    /\ Len(deps_seq) = fork_len
    /\ LET fork_hashes == {<<split_idx + j - 1, branch_seq[j]>> : j \in 1..fork_len}
       IN /\ Cardinality(fork_hashes) = fork_len
          /\ fork_hashes \cap seen_block_hashes = {}
          /\ LET orphaned_hashes == {canonical_chain[i].hash : i \in split_idx..Len(canonical_chain)}
                 quarantined_recs == [k \in DepositKeys |->
                     IF k[2] \in orphaned_hashes /\ records[k] = "PendingConfirmation"
                     THEN "QuarantinedOnReorg"
                     ELSE records[k]]
                 fork_blocks == [j \in 1..fork_len |->
                     [height |-> split_idx + j - 1,
                      hash |-> <<split_idx + j - 1, branch_seq[j]>>,
                      deposits |-> deps_seq[j]]]
                 new_chain == SubSeq(canonical_chain, 1, split_idx - 1) \o fork_blocks
                 \* Apply IngestDeposits sequentially across fork_blocks
                 post_recs == [k \in DepositKeys |->
                     IF \E j \in 1..fork_len :
                            /\ k[2] = fork_blocks[j].hash
                            /\ k[1] \in fork_blocks[j].deposits
                            /\ quarantined_recs[k] = "UNSEEN"
                            /\ finalized_txouts[k[1]] = NoHash
                     THEN "PendingConfirmation"
                     ELSE quarantined_recs[k]]
                 ingest_dups == Cardinality({j \in 1..fork_len :
                     \E d \in fork_blocks[j].deposits :
                         quarantined_recs[<<d, fork_blocks[j].hash>>] /= "UNSEEN"
                         \/ finalized_txouts[d] /= NoHash})
             IN /\ seen_block_hashes' = seen_block_hashes \cup fork_hashes
                /\ AdvanceFinalityStep(
                        new_chain, post_recs, finalized_height, finalized_txouts,
                        finalized_chain, credited_keys, ledger_balance, omnibus_debited,
                        IncDup(duplicate_credits_prevented, ingest_dups))

\* Deep reorg rejection guard (ChainError::DeepReorgRejected, lines 342-358).
DeepReorgRejected(split_idx) ==
    /\ Len(canonical_chain) >= 1
    /\ split_idx \in 1..Len(canonical_chain)
    /\ (split_idx <= finalized_height \/ (Len(canonical_chain) - split_idx + 1) > FinalityConfirmations)
    /\ UNCHANGED vars

\* FinalityTracker::notify_deposit(block_height, block_hash, deposit):
\* Explicit deposit notification against an existing canonical block.
NotifyDeposit(i, d) ==
    /\ i \in 1..Len(canonical_chain)
    /\ LET blk == canonical_chain[i]
           key == <<d, blk.hash>>
       IN IF records[key] /= "UNSEEN" \/ finalized_txouts[d] /= NoHash
          THEN /\ duplicate_credits_prevented' = IncDup(duplicate_credits_prevented, 1)
               /\ UNCHANGED <<canonical_chain, finalized_height, finalized_chain, records,
                              finalized_txouts, seen_block_hashes, credited_keys,
                              ledger_balance, omnibus_debited>>
          ELSE LET post_recs == [records EXCEPT ![key] = "PendingConfirmation"]
               IN /\ UNCHANGED seen_block_hashes
                  /\ AdvanceFinalityStep(
                          canonical_chain, post_recs, finalized_height, finalized_txouts,
                          finalized_chain, credited_keys, ledger_balance, omnibus_debited,
                          duplicate_credits_prevented)

-----------------------------------------------------------------------------
(* Next-State Relation & Specification *)

Next ==
    \/ \E branch \in BranchIds, deps \in SUBSET Deposits :
            ApplyBlock(branch, deps)
    \/ \E i \in 1..Len(canonical_chain) :
            DuplicateBlockNotification(i)
    \/ \E split_idx \in 1..Len(canonical_chain) :
            \E fork_len \in 1..Min(MaxHeight - split_idx + 1, Len(canonical_chain) - split_idx + 1) :
                \E branch_seq \in [1..fork_len -> BranchIds],
                   deps_seq \in [1..fork_len -> SUBSET Deposits] :
                    ApplyForkChain(split_idx, fork_len, branch_seq, deps_seq)
    \/ \E split_idx \in 1..Len(canonical_chain) :
            DeepReorgRejected(split_idx)
    \/ \E i \in 1..Len(canonical_chain), d \in Deposits :
            NotifyDeposit(i, d)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants (H-008) *)

\* Each (txid, vout) deposit is credited to ledger_balance at most once,
\* total credited == sum of finalized unique deposits, and double-entry
\* conservation holds (ledger_balance = omnibus_debited).
ExactlyOnceCredit ==
    /\ \A d \in Deposits :
        Cardinality({k \in credited_keys : k[1] = d}) <= 1
    /\ \A d \in Deposits :
        (finalized_txouts[d] /= NoHash) <=>
            (\E k \in credited_keys : k[1] = d /\ k[2] = finalized_txouts[d])
    /\ \A k \in credited_keys :
        records[k] = "Finalized"
    /\ ledger_balance = SumAmounts({d \in Deposits : finalized_txouts[d] /= NoHash})
    /\ Cardinality(credited_keys) = Cardinality({d \in Deposits : finalized_txouts[d] /= NoHash})
    /\ ledger_balance = omnibus_debited

\* Once a block/height reaches FinalityConfirmations and is finalized,
\* no reorg can orphan, replace, or revert it.
NoFinalizedReorg ==
    /\ finalized_height <= Len(canonical_chain)
    /\ Len(finalized_chain) = finalized_height
    /\ \A h \in 1..finalized_height :
        canonical_chain[h] = finalized_chain[h]
    /\ \A d \in Deposits :
        finalized_txouts[d] /= NoHash =>
            \E h \in 1..finalized_height : canonical_chain[h].hash = finalized_txouts[d]

\* Orphaned unfinalized deposits transition cleanly to QuarantinedOnReorg
\* and never credit user balances.
QuarantineSafety ==
    /\ \A k \in DepositKeys :
        records[k] = "QuarantinedOnReorg" =>
            /\ k \notin credited_keys
            /\ finalized_txouts[k[1]] /= k[2]
            /\ ~\E i \in 1..Len(canonical_chain) : canonical_chain[i].hash = k[2]
    /\ \A d \in Deposits :
        ((\E k \in DepositKeys : k[1] = d /\ records[k] = "QuarantinedOnReorg")
         /\ ~(\E k2 \in DepositKeys : k2[1] = d /\ records[k2] = "Finalized")) =>
            (finalized_txouts[d] = NoHash /\ \A k \in credited_keys : k[1] /= d)

\* User balances are always >= 0.
NonNegativeBalances ==
    ledger_balance >= 0

Symmetry == Permutations(Deposits)

====
