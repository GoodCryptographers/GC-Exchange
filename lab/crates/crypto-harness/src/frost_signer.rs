use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use frost_ed25519 as frost;
use frost::{
    Identifier, SigningPackage,
    keys::{KeyPackage, PublicKeyPackage, dkg},
    round1::{SigningCommitments, SigningNonces},
    round2::SignatureShare,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Unique identifier for a single FROST signing session.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId(pub String);

#[derive(Debug, Error)]
pub enum FrostError {
    #[error("invalid threshold parameters: min_signers={min_signers}, max_signers={max_signers}")]
    InvalidParameters { min_signers: u16, max_signers: u16 },

    #[error("insufficient signers: provided {provided}, required at least {required}")]
    SubThreshold { provided: usize, required: usize },

    #[error("unknown participant identifier: {0:?}")]
    UnknownParticipant(Identifier),

    #[error("nonce reuse / missing active nonce for session '{0}' (single-use invariant violated)")]
    NonceAlreadyConsumedOrMissing(String),

    #[error("duplicate session id '{0}' rejected to prevent nonce reuse")]
    DuplicateSessionId(String),

    #[error("commitment mismatch for participant {participant:?} in session '{session}'")]
    CommitmentMismatch {
        participant: Identifier,
        session: String,
    },

    #[error("FROST protocol error: {0}")]
    Protocol(String),
}

/// Per-participant state enforcing consume-on-sign single-use nonces (`H-002`).
struct ParticipantState {
    key_package: KeyPackage,
    active_nonces: HashMap<SessionId, (SigningNonces, SigningCommitments)>,
    consumed_sessions: HashSet<SessionId>,
}

/// Synthetic `t-of-n` FROST Ed25519 custody cluster.
///
/// Strictly for isolated synthetic laboratory testing — never uses real keys or funds.
pub struct FrostCustodyCluster {
    min_signers: u16,
    max_signers: u16,
    participants: BTreeMap<Identifier, ParticipantState>,
    pubkey_package: PublicKeyPackage,
    rng: ChaCha20Rng,
}

/// Pre-validates signer uniqueness and minimum threshold before mutating cluster state.
pub(crate) fn validate_unique_signers<T: Ord + Copy + std::fmt::Debug>(
    signers: &[T],
    min_signers: u16,
) -> Result<BTreeSet<T>, FrostError> {
    let mut unique = BTreeSet::new();
    for &id in signers {
        if !unique.insert(id) {
            return Err(FrostError::Protocol(format!(
                "duplicate signer identifier {id:?} in round1_commit"
            )));
        }
    }
    let required = usize::from(min_signers);
    if unique.len() < required {
        return Err(FrostError::SubThreshold {
            provided: unique.len(),
            required,
        });
    }
    Ok(unique)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrostRunSummary {
    pub threshold: String,
    pub dkg_succeeded: bool,
    pub threshold_sign_verified: bool,
    pub nonce_reuse_rejected: bool,
    pub commitment_tampering_rejected: bool,
    pub corrupted_share_rejected: bool,
    pub sub_threshold_rejected: bool,
}

impl FrostRunSummary {
    pub fn is_green(&self) -> bool {
        self.dkg_succeeded
            && self.threshold_sign_verified
            && self.nonce_reuse_rejected
            && self.commitment_tampering_rejected
            && self.corrupted_share_rejected
            && self.sub_threshold_rejected
    }
}

impl FrostCustodyCluster {
    /// Performs a full synthetic `min_signers`-of-`max_signers` FROST DKG with a deterministic seed.
    pub fn new_dkg(min_signers: u16, max_signers: u16, seed: u64) -> Result<Self, FrostError> {
        if min_signers < 2 || max_signers < min_signers {
            return Err(FrostError::InvalidParameters {
                min_signers,
                max_signers,
            });
        }

        let mut rng = ChaCha20Rng::seed_from_u64(seed);

        let mut round1_secret_packages = BTreeMap::new();
        let mut round1_packages = BTreeMap::new();

        for i in 1..=max_signers {
            let id = Identifier::try_from(i).map_err(|e| FrostError::Protocol(e.to_string()))?;
            let (secret_pkg, r1_pkg) = dkg::part1(id, max_signers, min_signers, &mut rng)
                .map_err(|e| FrostError::Protocol(e.to_string()))?;
            round1_secret_packages.insert(id, secret_pkg);
            round1_packages.insert(id, r1_pkg);
        }

        let mut round2_secret_packages = BTreeMap::new();
        let mut round2_received: BTreeMap<Identifier, BTreeMap<Identifier, dkg::round2::Package>> =
            BTreeMap::new();

        for (&id, r1_secret) in &round1_secret_packages {
            let mut others_r1 = round1_packages.clone();
            others_r1.remove(&id);

            let (r2_secret, r2_pkgs) = dkg::part2(r1_secret.clone(), &others_r1)
                .map_err(|e| FrostError::Protocol(e.to_string()))?;
            round2_secret_packages.insert(id, r2_secret);

            for (receiver_id, pkg) in r2_pkgs {
                round2_received
                    .entry(receiver_id)
                    .or_default()
                    .insert(id, pkg);
            }
        }

        let mut participants = BTreeMap::new();
        let mut group_pubkey_package: Option<PublicKeyPackage> = None;

        for (&id, r2_secret) in &round2_secret_packages {
            let mut others_r1 = round1_packages.clone();
            others_r1.remove(&id);
            let received_r2 = round2_received
                .get(&id)
                .ok_or_else(|| FrostError::Protocol("missing round2 packages".to_string()))?;

            let (key_package, pubkey_package) = dkg::part3(r2_secret, &others_r1, received_r2)
                .map_err(|e| FrostError::Protocol(e.to_string()))?;

            if let Some(existing) = &group_pubkey_package {
                if existing.verifying_key() != pubkey_package.verifying_key() {
                    return Err(FrostError::Protocol(
                        "DKG participants disagreed on group verifying key".to_string(),
                    ));
                }
            } else {
                group_pubkey_package = Some(pubkey_package);
            }

            participants.insert(
                id,
                ParticipantState {
                    key_package,
                    active_nonces: HashMap::new(),
                    consumed_sessions: HashSet::new(),
                },
            );
        }

        Ok(Self {
            min_signers,
            max_signers,
            participants,
            pubkey_package: group_pubkey_package
                .ok_or_else(|| FrostError::Protocol("empty DKG cluster".to_string()))?,
            rng,
        })
    }

    pub fn min_signers(&self) -> u16 {
        self.min_signers
    }

    pub fn max_signers(&self) -> u16 {
        self.max_signers
    }

    pub fn participant_ids(&self) -> Vec<Identifier> {
        self.participants.keys().copied().collect()
    }

    /// Returns the hex-encoded group verifying key.
    pub fn group_public_key_hex(&self) -> Result<String, FrostError> {
        let bytes = self
            .pubkey_package
            .verifying_key()
            .serialize()
            .map_err(|e| FrostError::Protocol(e.to_string()))?;
        Ok(hex::encode(bytes))
    }

    /// Verifies a FROST Ed25519 signature against the cluster's group verifying key.
    pub fn verify_signature(&self, message: &[u8], signature_bytes: &[u8]) -> Result<(), FrostError> {
        let sig = frost::Signature::deserialize(signature_bytes)
            .map_err(|e| FrostError::Protocol(e.to_string()))?;
        self.pubkey_package
            .verifying_key()
            .verify(message, &sig)
            .map_err(|e| FrostError::Protocol(e.to_string()))
    }

    /// Round 1: Generates fresh single-use nonces & commitments for a signing session.
    ///
    /// Pre-validates all signers (uniqueness, threshold, membership, and session freshness)
    /// before mutating any participant's nonce state.
    pub fn round1_commit(
        &mut self,
        session_id: &SessionId,
        signers: &[Identifier],
    ) -> Result<BTreeMap<Identifier, SigningCommitments>, FrostError> {
        let unique = validate_unique_signers(signers, self.min_signers)?;

        for &id in &unique {
            let state = self
                .participants
                .get(&id)
                .ok_or(FrostError::UnknownParticipant(id))?;
            if state.consumed_sessions.contains(session_id)
                || state.active_nonces.contains_key(session_id)
            {
                return Err(FrostError::DuplicateSessionId(session_id.0.clone()));
            }
        }

        let mut commitments = BTreeMap::new();
        for &id in signers {
            let state = self
                .participants
                .get_mut(&id)
                .expect("validated participant exists");
            let (nonces, comm) =
                frost::round1::commit(state.key_package.signing_share(), &mut self.rng);
            state.active_nonces.insert(session_id.clone(), (nonces, comm));
            commitments.insert(id, comm);
        }

        Ok(commitments)
    }

    /// Round 2: Produces a participant's partial signature share and **consumes** the session nonce.
    ///
    /// Also validates that the coordinator's `SigningPackage` contains this participant's exact
    /// Round-1 commitment (`H-002`, `H-003`).
    pub fn round2_sign_participant(
        &mut self,
        session_id: &SessionId,
        participant: Identifier,
        signing_package: &SigningPackage,
    ) -> Result<SignatureShare, FrostError> {
        let state = self
            .participants
            .get_mut(&participant)
            .ok_or(FrostError::UnknownParticipant(participant))?;

        let (nonces, expected_comm) = state
            .active_nonces
            .remove(session_id)
            .ok_or_else(|| FrostError::NonceAlreadyConsumedOrMissing(session_id.0.clone()))?;

        // Mark session permanently consumed even if verification fails (strict single-use invariant).
        state.consumed_sessions.insert(session_id.clone());

        let pkg_comm = signing_package.signing_commitment(&participant);
        if pkg_comm != Some(expected_comm) {
            return Err(FrostError::CommitmentMismatch {
                participant,
                session: session_id.0.clone(),
            });
        }

        frost::round2::sign(signing_package, &nonces, &state.key_package)
            .map_err(|e| FrostError::Protocol(e.to_string()))
    }

    /// Aggregates partial signature shares and verifies the resulting group signature.
    pub fn aggregate_and_verify(
        &self,
        signing_package: &SigningPackage,
        signature_shares: &BTreeMap<Identifier, SignatureShare>,
    ) -> Result<Vec<u8>, FrostError> {
        if signature_shares.len() < usize::from(self.min_signers) {
            return Err(FrostError::SubThreshold {
                provided: signature_shares.len(),
                required: usize::from(self.min_signers),
            });
        }

        let group_sig = frost::aggregate(signing_package, signature_shares, &self.pubkey_package)
            .map_err(|e| FrostError::Protocol(e.to_string()))?;

        self.pubkey_package
            .verifying_key()
            .verify(signing_package.message(), &group_sig)
            .map_err(|e| FrostError::Protocol(e.to_string()))?;

        group_sig
            .serialize()
            .map_err(|e| FrostError::Protocol(e.to_string()))
    }

    /// Convenience end-to-end threshold signing using the first `min_signers` participants.
    pub fn sign_message(
        &mut self,
        session_id: &SessionId,
        message: &[u8],
    ) -> Result<Vec<u8>, FrostError> {
        let signers: Vec<Identifier> = self
            .participants
            .keys()
            .copied()
            .take(usize::from(self.min_signers))
            .collect();

        let commitments = self.round1_commit(session_id, &signers)?;
        let signing_package = SigningPackage::new(commitments, message);

        let mut shares = BTreeMap::new();
        for id in signers {
            let share = self.round2_sign_participant(session_id, id, &signing_package)?;
            shares.insert(id, share);
        }

        self.aggregate_and_verify(&signing_package, &shares)
    }
}

/// Executes the full synthetic 2-of-3 FROST positive and adversarial negative security suite.
pub fn run_frost_security_suite(seed: u64) -> FrostRunSummary {
    let mut cluster = match FrostCustodyCluster::new_dkg(2, 3, seed) {
        Ok(c) => c,
        Err(_) => {
            return FrostRunSummary {
                threshold: "2-of-3".to_string(),
                dkg_succeeded: false,
                threshold_sign_verified: false,
                nonce_reuse_rejected: false,
                commitment_tampering_rejected: false,
                corrupted_share_rejected: false,
                sub_threshold_rejected: false,
            };
        }
    };

    let ids = cluster.participant_ids();
    let quorum = vec![ids[0], ids[1]];

    // 1. Happy path: 2-of-3 threshold signature verifies cleanly.
    let msg = b"GCEX-SYNTHETIC-WITHDRAWAL-INTENT-001";
    let session_ok = SessionId("sess-ok-1".to_string());
    let threshold_sign_verified = cluster
        .sign_message(&session_ok, msg)
        .and_then(|sig| cluster.verify_signature(msg, &sig))
        .is_ok();

    // 2. Nonce reuse negative test (H-002): attempting Round-2 sign again with consumed session fails.
    let session_reuse = SessionId("sess-reuse-2".to_string());
    let nonce_reuse_rejected = match cluster.round1_commit(&session_reuse, &quorum) {
        Ok(comms) => {
            let pkg1 = SigningPackage::new(comms.clone(), b"message-A");
            let pkg2 = SigningPackage::new(comms, b"message-B");
            let first = cluster.round2_sign_participant(&session_reuse, quorum[0], &pkg1);
            let second = cluster.round2_sign_participant(&session_reuse, quorum[0], &pkg2);
            first.is_ok() && matches!(second, Err(FrostError::NonceAlreadyConsumedOrMissing(_)))
        }
        Err(_) => false,
    };

    // 3. Commitment substitution / tampering negative test (H-003).
    let session_tamper = SessionId("sess-tamper-3".to_string());
    let session_other = SessionId("sess-other-3b".to_string());
    let commitment_tampering_rejected = match (
        cluster.round1_commit(&session_tamper, &quorum),
        cluster.round1_commit(&session_other, &quorum),
    ) {
        (Ok(mut comms), Ok(other_comms)) => {
            // Malicious coordinator swaps participant 0's commitment with one from another session.
            comms.insert(quorum[0], other_comms[&quorum[0]]);
            let tampered_pkg = SigningPackage::new(comms, b"tampered-msg");
            matches!(
                cluster.round2_sign_participant(&session_tamper, quorum[0], &tampered_pkg),
                Err(FrostError::CommitmentMismatch { .. })
            )
        }
        _ => false,
    };

    // 4. Corrupted partial signature share detection (identifiable abort, H-003).
    let session_corrupt = SessionId("sess-corrupt-4".to_string());
    let corrupted_share_rejected = match cluster.round1_commit(&session_corrupt, &quorum) {
        Ok(comms) => {
            let pkg = SigningPackage::new(comms, b"corrupt-share-msg");
            let s0 = cluster.round2_sign_participant(&session_corrupt, quorum[0], &pkg);
            let s1 = cluster.round2_sign_participant(&session_corrupt, quorum[1], &pkg);
            match (s0, s1) {
                (Ok(share0), Ok(share1)) => {
                    let mut raw = share1.serialize();
                    raw[0] ^= 0x01; // Flip a bit in participant 1's share.
                    let mut shares = BTreeMap::new();
                    shares.insert(quorum[0], share0);
                    match SignatureShare::deserialize(&raw) {
                        Ok(bad_share) => {
                            shares.insert(quorum[1], bad_share);
                            cluster.aggregate_and_verify(&pkg, &shares).is_err()
                        }
                        // Even if bit-flip produces an invalid scalar encoding, deserialization rejects it.
                        Err(_) => true,
                    }
                }
                _ => false,
            }
        }
        Err(_) => false,
    };

    // 5. Sub-threshold (< t, i.e., 1-of-3) signing rejection.
    let session_sub = SessionId("sess-sub-5".to_string());
    let sub_threshold_rejected = matches!(
        cluster.round1_commit(&session_sub, &[ids[0]]),
        Err(FrostError::SubThreshold {
            provided: 1,
            required: 2
        })
    );

    FrostRunSummary {
        threshold: "2-of-3".to_string(),
        dkg_succeeded: true,
        threshold_sign_verified,
        nonce_reuse_rejected,
        commitment_tampering_rejected,
        corrupted_share_rejected,
        sub_threshold_rejected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frost_2_of_3_positive_and_negative_invariants_hold() {
        let summary = run_frost_security_suite(20261214);
        assert!(summary.is_green(), "FROST suite failed: {:?}", summary);
    }

    #[test]
    fn frost_duplicate_session_id_is_rejected() {
        let mut cluster = FrostCustodyCluster::new_dkg(2, 3, 42).unwrap();
        let session = SessionId("dup-session".to_string());
        let _sig = cluster.sign_message(&session, b"first").unwrap();
        let err = cluster.sign_message(&session, b"second").unwrap_err();
        assert!(matches!(err, FrostError::DuplicateSessionId(_)));
    }

    #[test]
    fn round1_commit_rejects_duplicate_and_invalid_signers_atomically() {
        let mut cluster = FrostCustodyCluster::new_dkg(2, 3, 77).unwrap();
        let ids = cluster.participant_ids();
        let p1 = ids[0];
        let p2 = ids[1];
        let unknown = Identifier::try_from(99u16).unwrap();

        let sess_dup = SessionId("atomic-dup-signer".to_string());
        let err = cluster.round1_commit(&sess_dup, &[p1, p1]).unwrap_err();
        assert!(matches!(err, FrostError::Protocol(_)));
        // p1 must have no orphaned active nonce, so reusing sess_dup with valid quorum succeeds.
        assert!(cluster.round1_commit(&sess_dup, &[p1, p2]).is_ok());

        let sess_unknown = SessionId("atomic-unknown-second".to_string());
        let err = cluster
            .round1_commit(&sess_unknown, &[p1, unknown])
            .unwrap_err();
        assert!(matches!(err, FrostError::UnknownParticipant(id) if id == unknown));
        // p1 must have no orphaned active nonce, so reusing sess_unknown with valid quorum succeeds.
        assert!(cluster.round1_commit(&sess_unknown, &[p1, p2]).is_ok());
    }
}
