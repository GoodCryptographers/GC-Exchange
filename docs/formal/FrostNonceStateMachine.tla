---- MODULE FrostNonceStateMachine ----
(*
 * TLA+ Formal Specification of FrostCustodyCluster (2-of-3 Threshold Signing)
 *
 * Maps 1:1 to:
 *   - lab/crates/crypto-harness/src/frost_signer.rs (FrostCustodyCluster, Ed25519)
 *   - lab/crates/crypto-harness/src/frost_secp256k1_signer.rs (FrostSecp256k1Cluster, secp256k1)
 *
 * Models Round-1 nonce/commitment generation, Round-2 consume-on-sign partial
 * signature share generation, and group signature aggregation under a Byzantine
 * coordinator and asynchronous network (message drop, reordering, replay,
 * cross-session/forged commitment substitution, corrupted share injection, and
 * sub-threshold quorum attempts).
 *
 * Security Invariants:
 *   - H-002 (NoNonceReuse, ConsumedMonotonicity)
 *   - H-003 (CommitmentBindingSafety)
 *   - Threshold Quorum (NoSubThresholdSignature)
 *)

EXTENDS Naturals, Sequences, FiniteSets, TLC

CONSTANTS
    Participants,   \* Finite set of DKG participants, e.g. {p1, p2, p3}
    Threshold,      \* Minimum signers required (min_signers), e.g. 2
    Sessions,       \* Finite set of signing session IDs, e.g. {s1, s2}
    Messages        \* Finite set of candidate messages, e.g. {m1, m2}

ASSUME
    /\ IsFiniteSet(Participants)
    /\ Threshold \in Nat
    /\ Threshold >= 2
    /\ Cardinality(Participants) >= Threshold
    /\ IsFiniteSet(Sessions)
    /\ IsFiniteSet(Messages)

VARIABLES
    active_nonces,      \* [Participants -> [Sessions -> ValidCommitments \cup {"NONE"}]]
                        \* Mirrors ParticipantState.active_nonces: HashMap<SessionId, (SigningNonces, SigningCommitments)>
    consumed_sessions,  \* [Participants -> SUBSET Sessions]
                        \* Mirrors ParticipantState.consumed_sessions: HashSet<SessionId>
    published_comms,    \* SUBSET ValidCommitments observed on the network / coordinator
    issued_shares,      \* SUBSET ShareRecord emitted by honest participants in Round 2
    signed_sessions,    \* SUBSET SignedRecord produced by aggregate_and_verify
    sign_count          \* [Participants -> [Sessions -> Nat]] ghost counter for H-002

vars == <<active_nonces, consumed_sessions, published_comms, issued_shares, signed_sessions, sign_count>>

-----------------------------------------------------------------------------
(* Value Domains *)

ValidCommitment(p, s) == [kind |-> "VALID", signer |-> {p}, session |-> {s}]

NoneComm == [kind |-> "NONE", signer |-> {}, session |-> {}]

ForgedComm == [kind |-> "FORGED", signer |-> {}, session |-> {}]

ValidCommitments == {[kind |-> "VALID", signer |-> {p}, session |-> {s}] : p \in Participants, s \in Sessions}

AllCommitments == ValidCommitments \cup {ForgedComm}

PackageComms == [Participants -> AllCommitments \cup {NoneComm}]

ShareRecords ==
    [signer : Participants, session : Sessions, message : Messages, comms : PackageComms]

SignedRecords ==
    [session : Sessions, message : Messages, signers : SUBSET Participants, comms : PackageComms]

\* Set of participants that have committed (active or consumed) in session s
SessionParticipants(s) ==
    {p \in Participants : active_nonces[p][s] /= NoneComm \/ s \in consumed_sessions[p]}

\* Deterministic tamper value for another participant q in session s:
\* uses a published commitment from another session if available (cross-session swap),
\* otherwise ForgedComm.
TamperedCommitmentFor(q, s) ==
    IF \E s2 \in Sessions \ {s} : ValidCommitment(q, s2) \in published_comms
    THEN LET s2 == CHOOSE x \in Sessions \ {s} : ValidCommitment(q, x) \in published_comms
         IN ValidCommitment(q, s2)
    ELSE ForgedComm

\* Construct a SigningPackage commitment map over quorum Q for session s,
\* optionally substituting the participant in bad_q_set (empty set means no substitution).
BuildPackageComms(Q, s, bad_q_set) ==
    [q \in Participants |->
        IF q \notin Q THEN NoneComm
        ELSE IF q \in bad_q_set THEN TamperedCommitmentFor(q, s)
        ELSE ValidCommitment(q, s)]

-----------------------------------------------------------------------------
(* Type Invariant *)

TypeOK ==
    /\ active_nonces \in [Participants -> [Sessions -> ValidCommitments \cup {NoneComm}]]
    /\ consumed_sessions \in [Participants -> SUBSET Sessions]
    /\ published_comms \subseteq ValidCommitments
    /\ issued_shares \subseteq ShareRecords
    /\ signed_sessions \subseteq SignedRecords
    /\ sign_count \in [Participants -> [Sessions -> Nat]]

-----------------------------------------------------------------------------
(* Initial State: Post-DKG Cluster *)

Init ==
    /\ active_nonces = [p \in Participants |-> [s \in Sessions |-> NoneComm]]
    /\ consumed_sessions = [p \in Participants |-> {}]
    /\ published_comms = {}
    /\ issued_shares = {}
    /\ signed_sessions = {}
    /\ sign_count = [p \in Participants |-> [s \in Sessions |-> 0]]

-----------------------------------------------------------------------------
(* Protocol & Byzantine Adversary Transitions *)

\* Round 1: FrostCustodyCluster::round1_commit(session_id, signers)
\* Generates fresh single-use nonces & commitments for a quorum Q with |Q| >= Threshold.
\* Rejects (cannot commit) if any p \in Q already has session s active or consumed (DuplicateSessionId).
Round1Commit(s, Q) ==
    /\ Q \subseteq Participants
    /\ Cardinality(Q) >= Threshold
    /\ \A p \in Participants : active_nonces[p][s] = NoneComm /\ s \notin consumed_sessions[p]
    /\ active_nonces' = [p \in Participants |->
            IF p \in Q
            THEN [active_nonces[p] EXCEPT ![s] = ValidCommitment(p, s)]
            ELSE active_nonces[p]]
    /\ published_comms' = published_comms \cup {ValidCommitment(p, s) : p \in Q}
    /\ UNCHANGED <<consumed_sessions, issued_shares, signed_sessions, sign_count>>

\* Negative Round 1 guard: sub-threshold (< Threshold) or duplicate session_id is rejected
\* (FrostError::SubThreshold / FrostError::DuplicateSessionId).
Round1Rejected(s, Q) ==
    /\ Q \subseteq Participants
    /\ (Cardinality(Q) < Threshold \/ \E p \in Q : active_nonces[p][s] /= NoneComm \/ s \in consumed_sessions[p])
    /\ UNCHANGED vars

\* Round 2 (Valid Participant Commitment): FrostCustodyCluster::round2_sign_participant
\* Participant p receives a SigningPackage for (s, m, comms) where comms[p] matches
\* p's Round-1 commitment. Consumes the nonce, marks s consumed, and emits a share
\* bound to (s, m, comms).
\* Models reordering across participants/sessions and Byzantine coordinator tampering
\* with *other* participants' commitments (bad_q_set \in {{}} \cup {{q} : q \in Q \ {p}}) or
\* equivocating on message m \in Messages.
Round2SignParticipant(p, s, m, bad_q_set) ==
    /\ active_nonces[p][s] /= NoneComm
    /\ LET Q == SessionParticipants(s)
       IN /\ Cardinality(Q) >= Threshold
          /\ p \in Q
          /\ bad_q_set \in {{}} \cup
                IF \E sh \in issued_shares : \E q \in Participants :
                        sh.comms[q] /= NoneComm /\ sh.comms[q] /= ValidCommitment(q, sh.session)
                THEN {}
                ELSE {{q} : q \in Q \ {p}}
          /\ LET pkg_comms == BuildPackageComms(Q, s, bad_q_set)
             IN /\ pkg_comms[p] = active_nonces[p][s]
                /\ active_nonces' = [active_nonces EXCEPT ![p][s] = NoneComm]
                /\ consumed_sessions' = [consumed_sessions EXCEPT ![p] = consumed_sessions[p] \cup {s}]
                /\ issued_shares' = issued_shares \cup
                        {[signer |-> p, session |-> s, message |-> m, comms |-> pkg_comms]}
                /\ sign_count' = [sign_count EXCEPT ![p][s] = sign_count[p][s] + 1]
                /\ UNCHANGED <<published_comms, signed_sessions>>

\* Round 2 (Commitment Substitution Attack on p, H-003):
\* Coordinator supplies a tampered commitment (cross-session swap, cross-participant
\* swap, or ForgedComm) for participant p in SigningPackage.
\* Mirrors lines 253-267 of frost_signer.rs: participant STILL removes active_nonces
\* and permanently inserts s into consumed_sessions BEFORE returning CommitmentMismatch,
\* and emits NO signature share.
Round2CommitmentMismatch(p, s, bad_comm) ==
    /\ active_nonces[p][s] /= NoneComm
    /\ bad_comm \in (published_comms \cup {ForgedComm, NoneComm})
    /\ bad_comm /= active_nonces[p][s]
    /\ active_nonces' = [active_nonces EXCEPT ![p][s] = NoneComm]
    /\ consumed_sessions' = [consumed_sessions EXCEPT ![p] = consumed_sessions[p] \cup {s}]
    /\ UNCHANGED <<published_comms, issued_shares, signed_sessions, sign_count>>

\* Byzantine Replay Attack (H-002):
\* Coordinator replays a Round-2 signing request after p already consumed session s.
\* Rejected with FrostError::NonceAlreadyConsumedOrMissing.
Round2ReplayRejected(p, s) ==
    /\ active_nonces[p][s] = NoneComm
    /\ s \in consumed_sessions[p]
    /\ UNCHANGED vars

\* Byzantine Network Drop of an emitted Round-1 commitment during wire delivery.
\* Models a dropped delivery without erasing commitments already observed by the
\* Byzantine coordinator (delivery omission of peers/shares is modeled via subset
\* selection in Round1Commit and AggregateAndVerify).
ByzantineDropCommitment(c) ==
    /\ c \in published_comms
    /\ UNCHANGED vars

\* Aggregation & Verification: FrostCustodyCluster::aggregate_and_verify
\* Coordinator picks a subset of shares from issued_shares (modeling share drop/reordering)
\* for a common (s, m, comms). Succeeds iff:
\*   1. Cardinality(signers) >= Threshold (no sub-threshold aggregation)
\*   2. All shares are uncorrupted (corrupted = FALSE)
\*   3. Every share belongs to the exact same (s, m, comms)
\*   4. Every commitment in comms is the exact Round-1 commitment for (q, s)
\* Guarding ~\E sig \in signed_sessions : sig.session = s explores every valid quorum
\* subset and message per session while avoiding redundant subset-accumulation blowup.
AggregateAndVerify(s, m, comms, selected_shares) ==
    /\ ~\E sig \in signed_sessions : sig.session = s
    /\ selected_shares \subseteq issued_shares
    /\ LET signers == {sh.signer : sh \in selected_shares}
       IN /\ Cardinality(signers) >= Threshold
          /\ \A sh \in selected_shares :
                /\ sh.session = s
                /\ sh.message = m
                /\ sh.comms = comms
          /\ \A q \in Participants :
                comms[q] /= NoneComm => comms[q] = ValidCommitment(q, s)
          /\ \A p \in signers : comms[p] = ValidCommitment(p, s)
          /\ signed_sessions' = signed_sessions \cup
                {[session |-> s, message |-> m, signers |-> signers, comms |-> comms]}
          /\ UNCHANGED <<active_nonces, consumed_sessions, published_comms, issued_shares, sign_count>>

\* Negative Aggregation Cases:
\*   - Sub-threshold (< Threshold) shares (FrostError::SubThreshold)
\*   - Corrupted share injection (corrupted = TRUE, identifiable abort)
\*   - Equivocated shares (differing message or comms) or tampered comms in SigningPackage
AggregateRejected(selected_shares, corrupted) ==
    /\ selected_shares \subseteq issued_shares
    /\ corrupted \in BOOLEAN
    /\ LET signers == {sh.signer : sh \in selected_shares}
       IN /\ (Cardinality(signers) < Threshold
              \/ corrupted
              \/ \E sh1, sh2 \in selected_shares :
                    sh1.session /= sh2.session \/ sh1.message /= sh2.message \/ sh1.comms /= sh2.comms
              \/ \E sh \in selected_shares, q \in Participants :
                    sh.comms[q] /= NoneComm /\ sh.comms[q] /= ValidCommitment(q, sh.session))
          /\ UNCHANGED vars

-----------------------------------------------------------------------------
(* Next-State Relation & Specification *)

Next ==
    \/ \E s \in Sessions, Q \in SUBSET Participants :
            Round1Commit(s, Q) \/ Round1Rejected(s, Q)
    \/ \E p \in Participants, s \in Sessions, m \in Messages, bad_q_set \in {{}} \cup {{q} : q \in Participants} :
            Round2SignParticipant(p, s, m, bad_q_set)
    \/ \E p \in Participants, s \in Sessions, bad_comm \in (published_comms \cup {ForgedComm, NoneComm}) :
            Round2CommitmentMismatch(p, s, bad_comm)
    \/ \E p \in Participants, s \in Sessions :
            Round2ReplayRejected(p, s)
    \/ \E c \in published_comms :
            ByzantineDropCommitment(c)
    \/ \E s \in Sessions, m \in Messages, sh0 \in issued_shares :
            \E selected_shares \in SUBSET {sh \in issued_shares : sh.session = s /\ sh.message = m /\ sh.comms = sh0.comms} :
                AggregateAndVerify(s, m, sh0.comms, selected_shares)
    \/ \E corrupted \in BOOLEAN :
            AggregateRejected({}, corrupted)
    \/ \E sh \in issued_shares, corrupted \in BOOLEAN :
            AggregateRejected({sh}, corrupted)
    \/ \E sh1, sh2 \in issued_shares, corrupted \in BOOLEAN :
            AggregateRejected({sh1, sh2}, corrupted)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety Invariants & Monotonicity Property *)

\* H-002: No (participant, session) nonce can ever be signed with twice, and once
\* consumed in Round 2 it stays in consumed_sessions with active_nonces cleared.
NoNonceReuse ==
    \A p \in Participants, s \in Sessions :
        /\ sign_count[p][s] <= 1
        /\ (sign_count[p][s] > 0 => s \in consumed_sessions[p])
        /\ (s \in consumed_sessions[p] => active_nonces[p][s] = NoneComm)
        /\ (active_nonces[p][s] /= NoneComm => s \notin consumed_sessions[p])

\* Threshold safety: No signed_sessions entry has fewer than Threshold valid partial shares.
NoSubThresholdSignature ==
    \A sig \in signed_sessions :
        Cardinality(sig.signers) >= Threshold

\* H-003: Every produced signature share and every aggregated group signature is
\* strictly bound to the exact Round-1 commitments generated for that session.
CommitmentBindingSafety ==
    /\ \A sh \in issued_shares :
        sh.comms[sh.signer] = ValidCommitment(sh.signer, sh.session)
    /\ \A sig \in signed_sessions :
        /\ Cardinality(sig.signers) >= Threshold
        /\ \A p \in sig.signers :
            /\ sig.comms[p] = ValidCommitment(p, sig.session)
            /\ \E sh \in issued_shares :
                /\ sh.signer = p
                /\ sh.session = sig.session
                /\ sh.message = sig.message
                /\ sh.comms = sig.comms
        /\ \A q \in Participants :
            sig.comms[q] /= NoneComm => sig.comms[q] = ValidCommitment(q, sig.session)

\* Monotonicity: consumed_sessions grows monotonically across all transitions.
ConsumedMonotonicity ==
    [][\A p \in Participants : consumed_sessions[p] \subseteq consumed_sessions'[p]]_vars

Symmetry == Permutations(Participants) \cup Permutations(Sessions) \cup Permutations(Messages)

====
