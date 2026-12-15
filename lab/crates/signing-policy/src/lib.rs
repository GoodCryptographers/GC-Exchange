//! GC-EXCHANGE Synthetic Signing-Authorization Engine (`GCEX-02` & `GCEX-03`).
//!
//! Enforces:
//! - Domain-separated, length-prefixed canonical serialization of `WithdrawalIntent` (`H-009`)
//!   to guarantee a 1-to-1 bijection between ledger intent and FROST signing payload.
//! - Destination allowlist, per-window atomic velocity cap, and `m-of-n` approver quorum (`H-004`).
//! - Strict state-machine transitions (`Pending -> Approved -> Signed -> BroadcastSimulated`
//!   or `Rejected`) with replay protection and cryptographic FROST binding.

#![allow(unexpected_cfgs)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
use crypto_harness::{FrostCustodyCluster, FrostError, SessionId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const DOMAIN_SEPARATOR: &[u8] = b"GCEX-V1-WITHDRAWAL-INTENT";

/// Canonical synthetic withdrawal intent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawalIntent {
    pub intent_id: String,
    pub account_id: String,
    pub asset: String,
    pub amount_atomic: i128,
    pub destination: String,
    pub nonce: u64,
}

impl WithdrawalIntent {
    /// Produces an unambiguous, domain-separated, length-prefixed byte encoding (`H-009`).
    ///
    /// Length-prefixing every variable-length field eliminates delimiter-injection collisions
    /// such as `("ab", "c")` vs `("a", "bc")`.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(DOMAIN_SEPARATOR);
        write_len_prefixed(&mut buf, self.intent_id.as_bytes());
        write_len_prefixed(&mut buf, self.account_id.as_bytes());
        write_len_prefixed(&mut buf, self.asset.as_bytes());
        buf.extend_from_slice(&self.amount_atomic.to_be_bytes());
        write_len_prefixed(&mut buf, self.destination.as_bytes());
        buf.extend_from_slice(&self.nonce.to_be_bytes());
        buf
    }

    /// SHA-256 digest of the canonical domain-separated encoding.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.canonical_bytes());
        let out = hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }

    pub fn digest_hex(&self) -> String {
        hex::encode(self.digest())
    }
}

fn write_len_prefixed(buf: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("field length fits in u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(field);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IntentStatus {
    Pending,
    Approved,
    Signed,
    BroadcastSimulated,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub allowed_destinations: BTreeSet<String>,
    pub authorized_approvers: BTreeSet<String>,
    pub min_approvals: usize,
    pub velocity_cap_atomic: i128,
    pub velocity_window_secs: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedWithdrawalReceipt {
    pub intent_id: String,
    pub intent_digest_hex: String,
    pub group_public_key_hex: String,
    pub signature_hex: String,
    pub approvers: Vec<String>,
    pub signed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub intent: WithdrawalIntent,
    pub status: IntentStatus,
    pub approvers: BTreeSet<String>,
    pub created_at: DateTime<Utc>,
    pub receipt: Option<SignedWithdrawalReceipt>,
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("amount must be strictly positive, got {0}")]
    NonPositiveAmount(i128),

    #[error("destination '{0}' is not on the synthetic allowlist")]
    DestinationNotAllowed(String),

    #[error("replay detected: intent_id '{0}' or (account, nonce) already registered")]
    ReplayDetected(String),

    #[error("velocity cap exceeded: requested {requested}, remaining window capacity {remaining}")]
    VelocityCapExceeded { requested: i128, remaining: i128 },

    #[error("unknown intent '{0}'")]
    IntentNotFound(String),

    #[error("approver '{0}' is not authorized")]
    UnauthorizedApprover(String),

    #[error("approver '{0}' already approved intent '{1}'")]
    DuplicateApproval(String, String),

    #[error("invalid state transition for intent '{intent_id}': current status is {status:?}")]
    InvalidState {
        intent_id: String,
        status: IntentStatus,
    },

    #[error("FROST signing failed: {0}")]
    Frost(#[from] FrostError),
}

/// Stateful synthetic custody policy engine.
pub struct SigningPolicyEngine {
    config: PolicyConfig,
    records: BTreeMap<String, PolicyRecord>,
    used_account_nonces: HashSet<(String, u64)>,
    velocity_log: Vec<(DateTime<Utc>, i128)>,
    signed_digests: HashMap<String, SignedWithdrawalReceipt>,
}

impl SigningPolicyEngine {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            records: BTreeMap::new(),
            used_account_nonces: HashSet::new(),
            velocity_log: Vec::new(),
            signed_digests: HashMap::new(),
        }
    }

    /// Registers a new withdrawal intent after validating amount, allowlist, replay, and velocity cap.
    ///
    /// Velocity capacity is reserved atomically at submission to prevent concurrent TOCTOU quota bypass (`H-004`).
    pub fn submit_intent(
        &mut self,
        intent: WithdrawalIntent,
        now: DateTime<Utc>,
    ) -> Result<&PolicyRecord, PolicyError> {
        if intent.amount_atomic <= 0 {
            return Err(PolicyError::NonPositiveAmount(intent.amount_atomic));
        }
        if !self.config.allowed_destinations.contains(&intent.destination) {
            return Err(PolicyError::DestinationNotAllowed(intent.destination));
        }
        let nonce_key = (intent.account_id.clone(), intent.nonce);
        if self.records.contains_key(&intent.intent_id)
            || self.used_account_nonces.contains(&nonce_key)
        {
            return Err(PolicyError::ReplayDetected(intent.intent_id));
        }

        // Prune expired velocity entries and check atomic window capacity.
        let cutoff = now - Duration::seconds(self.config.velocity_window_secs);
        self.velocity_log.retain(|(ts, _)| *ts >= cutoff);
        let used: i128 = self.velocity_log.iter().map(|(_, amt)| *amt).sum();
        let remaining = self.config.velocity_cap_atomic.saturating_sub(used);
        if intent.amount_atomic > remaining {
            return Err(PolicyError::VelocityCapExceeded {
                requested: intent.amount_atomic,
                remaining,
            });
        }

        // Reserve velocity quota atomically on acceptance.
        self.velocity_log.push((now, intent.amount_atomic));
        self.used_account_nonces.insert(nonce_key);

        let id = intent.intent_id.clone();
        self.records.insert(
            id.clone(),
            PolicyRecord {
                intent,
                status: IntentStatus::Pending,
                approvers: BTreeSet::new(),
                created_at: now,
                receipt: None,
            },
        );

        Ok(self.records.get(&id).expect("just inserted"))
    }

    /// Records an approver's vote. Transitions `Pending -> Approved` once `min_approvals` distinct
    /// authorized approvers have signed off.
    pub fn approve_intent(
        &mut self,
        intent_id: &str,
        approver: &str,
    ) -> Result<IntentStatus, PolicyError> {
        if !self.config.authorized_approvers.contains(approver) {
            return Err(PolicyError::UnauthorizedApprover(approver.to_string()));
        }

        let record = self
            .records
            .get_mut(intent_id)
            .ok_or_else(|| PolicyError::IntentNotFound(intent_id.to_string()))?;

        if record.status != IntentStatus::Pending {
            return Err(PolicyError::InvalidState {
                intent_id: intent_id.to_string(),
                status: record.status,
            });
        }

        if !record.approvers.insert(approver.to_string()) {
            return Err(PolicyError::DuplicateApproval(
                approver.to_string(),
                intent_id.to_string(),
            ));
        }

        if record.approvers.len() >= self.config.min_approvals {
            record.status = IntentStatus::Approved;
        }

        Ok(record.status)
    }

    /// Signs an `Approved` intent with the synthetic FROST cluster, binding the signature to the
    /// canonical domain-separated digest and transitioning atomically to `Signed`.
    pub fn sign_approved_intent(
        &mut self,
        intent_id: &str,
        cluster: &mut FrostCustodyCluster,
        now: DateTime<Utc>,
    ) -> Result<SignedWithdrawalReceipt, PolicyError> {
        let record = self
            .records
            .get_mut(intent_id)
            .ok_or_else(|| PolicyError::IntentNotFound(intent_id.to_string()))?;

        if record.status != IntentStatus::Approved {
            return Err(PolicyError::InvalidState {
                intent_id: intent_id.to_string(),
                status: record.status,
            });
        }

        let digest = record.intent.digest();
        let session_id = SessionId(format!("intent-{}", record.intent.intent_id));
        let sig_bytes = cluster.sign_message(&session_id, &digest)?;
        cluster.verify_signature(&digest, &sig_bytes)?;

        let receipt = SignedWithdrawalReceipt {
            intent_id: record.intent.intent_id.clone(),
            intent_digest_hex: hex::encode(digest),
            group_public_key_hex: cluster.group_public_key_hex()?,
            signature_hex: hex::encode(&sig_bytes),
            approvers: record.approvers.iter().cloned().collect(),
            signed_at: now,
        };

        record.status = IntentStatus::Signed;
        record.receipt = Some(receipt.clone());
        self.signed_digests
            .insert(receipt.intent_id.clone(), receipt.clone());

        Ok(receipt)
    }

    pub fn get_record(&self, intent_id: &str) -> Option<&PolicyRecord> {
        self.records.get(intent_id)
    }

    pub fn signed_receipts(&self) -> impl Iterator<Item = &SignedWithdrawalReceipt> {
        self.signed_digests.values()
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> PolicyConfig {
        PolicyConfig {
            allowed_destinations: BTreeSet::from(["syn_addr_vault_1".to_string()]),
            authorized_approvers: BTreeSet::from([
                "approver_a".to_string(),
                "approver_b".to_string(),
                "approver_c".to_string(),
            ]),
            min_approvals: 2,
            velocity_cap_atomic: 1_000_000,
            velocity_window_secs: 3600,
        }
    }

    fn sample_intent(id: &str, amount: i128, nonce: u64) -> WithdrawalIntent {
        WithdrawalIntent {
            intent_id: id.to_string(),
            account_id: "user_alice".to_string(),
            asset: "SYN_BTC".to_string(),
            amount_atomic: amount,
            destination: "syn_addr_vault_1".to_string(),
            nonce,
        }
    }

    #[test]
    fn canonical_serialization_prevents_delimiter_collision() {
        let a = WithdrawalIntent {
            intent_id: "ab".to_string(),
            account_id: "c".to_string(),
            asset: "SYN".to_string(),
            amount_atomic: 100,
            destination: "dest".to_string(),
            nonce: 1,
        };
        let b = WithdrawalIntent {
            intent_id: "a".to_string(),
            account_id: "bc".to_string(),
            asset: "SYN".to_string(),
            amount_atomic: 100,
            destination: "dest".to_string(),
            nonce: 1,
        };
        assert_ne!(a.canonical_bytes(), b.canonical_bytes());
        assert_ne!(a.digest(), b.digest());
    }

    #[test]
    fn quorum_velocity_allowlist_and_frost_binding_work_end_to_end() {
        let mut engine = SigningPolicyEngine::new(test_config());
        let mut cluster = FrostCustodyCluster::new_dkg(2, 3, 99).unwrap();
        let now = Utc::now();

        // Allowlist rejection
        let mut bad_dest = sample_intent("w-bad", 100, 1);
        bad_dest.destination = "syn_addr_attacker".to_string();
        assert!(matches!(
            engine.submit_intent(bad_dest, now),
            Err(PolicyError::DestinationNotAllowed(_))
        ));

        // Valid submission
        let intent = sample_intent("w-1", 600_000, 1);
        engine.submit_intent(intent.clone(), now).unwrap();

        // Velocity cap prevents second 600_000 withdrawal in same window
        let intent2 = sample_intent("w-2", 600_000, 2);
        assert!(matches!(
            engine.submit_intent(intent2, now),
            Err(PolicyError::VelocityCapExceeded { .. })
        ));

        // Cannot sign before quorum
        assert!(matches!(
            engine.sign_approved_intent("w-1", &mut cluster, now),
            Err(PolicyError::InvalidState { .. })
        ));

        // Duplicate approval rejected
        assert_eq!(
            engine.approve_intent("w-1", "approver_a").unwrap(),
            IntentStatus::Pending
        );
        assert!(matches!(
            engine.approve_intent("w-1", "approver_a"),
            Err(PolicyError::DuplicateApproval(_, _))
        ));

        // Second distinct approver meets 2-of-3 quorum
        assert_eq!(
            engine.approve_intent("w-1", "approver_b").unwrap(),
            IntentStatus::Approved
        );

        // FROST signs canonical digest and verifies
        let receipt = engine.sign_approved_intent("w-1", &mut cluster, now).unwrap();
        assert_eq!(receipt.intent_digest_hex, intent.digest_hex());
        let sig_bytes = hex::decode(&receipt.signature_hex).unwrap();
        cluster
            .verify_signature(&intent.digest(), &sig_bytes)
            .unwrap();

        // Replay signing rejected
        assert!(matches!(
            engine.sign_approved_intent("w-1", &mut cluster, now),
            Err(PolicyError::InvalidState { .. })
        ));
    }
}
