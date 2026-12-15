//! GCEX-08: Synthetic Key Lifecycle & HSM Boundary Simulator.
//!
//! Strictly for isolated synthetic laboratory testing — never uses real keys or funds.
//! Enforces:
//! - Deterministic synthetic seed/key isolation inside [`SyntheticHsmSlot`] (`Zeroizing<[u8; 32]>`).
//! - Active-only signing invariant across key epochs.
//! - Bounded dual-validity verification window during key rotation.
//! - Explicit secret material zeroization on expiration retirement and immediate revocation.
//! - Synthetic 2-of-3 FROST Ed25519 DKG epoch rollover verification via [`FrostCustodyCluster`].

use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Duration, Utc};
use crypto_harness::{FrostCustodyCluster, FrostError, SessionId};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

/// Lifecycle state of a synthetic cryptographic key epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyStatus {
    /// Currently active epoch; allowed for both signing and verification.
    Active,
    /// Previously active epoch still accepted for verification until `valid_until`.
    RotatingDualValid { valid_until: DateTime<Utc> },
    /// Expired or superseded epoch; rejected for signing and verification, slot wiped.
    Retired,
    /// Compromised or administratively revoked epoch; immediately rejected and slot wiped.
    Revoked,
}

/// Public metadata for a managed key epoch (contains no secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub epoch: u64,
    pub public_key_hex: String,
    pub status: KeyStatus,
    pub created_at: DateTime<Utc>,
}

/// Errors produced by key lifecycle and HSM slot boundary enforcement.
#[derive(Debug, Error)]
pub enum KeyLifecycleError {
    #[error("no active key epoch is currently available for signing or rotation")]
    NoActiveKey,

    #[error("key lifecycle manager has already been initialized")]
    AlreadyInitialized,

    #[error("dual validity window must be strictly positive seconds")]
    InvalidDualValidityWindow,

    #[error("key epoch {0} was not found")]
    EpochNotFound(u64),

    #[error("key epoch {0} is not active and cannot be used for signing")]
    KeyNotActiveForSigning(u64),

    #[error("key epoch {0} is retired")]
    EpochRetired(u64),

    #[error("key epoch {0} is revoked")]
    EpochRevoked(u64),

    #[error("signature verification failed")]
    VerificationFailed,

    #[error("FROST custody cluster error: {0}")]
    Frost(#[from] FrostError),
}

/// Isolated synthetic HSM slot holding zeroized private seed material and signing handle.
///
/// Private key bytes are never exposed outside this slot and are explicitly wiped on
/// retirement or revocation.
pub struct SyntheticHsmSlot {
    seed_material: Zeroizing<[u8; 32]>,
    signing_key: Option<SigningKey>,
    verifying_key: VerifyingKey,
    wiped: bool,
}

impl fmt::Debug for SyntheticHsmSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyntheticHsmSlot")
            .field("public_key_hex", &hex::encode(self.verifying_key.as_bytes()))
            .field("wiped", &self.wiped)
            .finish_non_exhaustive()
    }
}

impl SyntheticHsmSlot {
    /// Constructs a synthetic HSM slot deterministically from a `u64` test seed.
    pub fn from_seed(seed: u64) -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let mut seed_material = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut *seed_material);

        let signing_key = SigningKey::from_bytes(&seed_material);
        let verifying_key = signing_key.verifying_key();

        Self {
            seed_material,
            signing_key: Some(signing_key),
            verifying_key,
            wiped: false,
        }
    }

    /// Returns the public verifying key associated with this slot.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Returns `true` if the secret key material in this slot has been zeroized and dropped.
    pub fn is_wiped(&self) -> bool {
        self.wiped
    }

    /// Signs `msg` inside the HSM boundary if the slot has not been wiped.
    fn sign(&self, msg: &[u8]) -> Option<[u8; 64]> {
        if self.wiped {
            return None;
        }
        self.signing_key
            .as_ref()
            .map(|sk| sk.sign(msg).to_bytes())
    }

    /// Explicitly zeroizes the seed material and drops the signing key handle.
    pub fn wipe(&mut self) {
        self.seed_material.zeroize();
        self.signing_key = None;
        self.wiped = true;
    }
}

struct EpochEntry {
    metadata: KeyMetadata,
    verifying_key: VerifyingKey,
    slot: SyntheticHsmSlot,
}

/// Manages synthetic key epochs, bounded dual-validity rotations, and HSM slot wiping.
#[derive(Default)]
pub struct KeyLifecycleManager {
    epochs: BTreeMap<u64, EpochEntry>,
    active_epoch: Option<u64>,
}

impl KeyLifecycleManager {
    /// Creates an uninitialized [`KeyLifecycleManager`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates epoch `1` as [`KeyStatus::Active`].
    ///
    /// Fails with [`KeyLifecycleError::AlreadyInitialized`] if called more than once.
    pub fn generate_initial_epoch(
        &mut self,
        seed: u64,
        now: DateTime<Utc>,
    ) -> Result<u64, KeyLifecycleError> {
        if !self.epochs.is_empty() {
            return Err(KeyLifecycleError::AlreadyInitialized);
        }

        let epoch = 1;
        let slot = SyntheticHsmSlot::from_seed(seed);
        let verifying_key = slot.verifying_key();
        let metadata = KeyMetadata {
            epoch,
            public_key_hex: hex::encode(verifying_key.as_bytes()),
            status: KeyStatus::Active,
            created_at: now,
        };

        self.epochs.insert(
            epoch,
            EpochEntry {
                metadata,
                verifying_key,
                slot,
            },
        );
        self.active_epoch = Some(epoch);
        Ok(epoch)
    }

    /// Rotates from the current active epoch `N` to a new active epoch `N + 1`.
    ///
    /// - Rejects `dual_validity_secs <= 0` with [`KeyLifecycleError::InvalidDualValidityWindow`].
    /// - Retires and wipes any older [`KeyStatus::RotatingDualValid`] epochs so at most one
    ///   active and one dual-valid epoch exist concurrently.
    /// - Demotes epoch `N` to [`KeyStatus::RotatingDualValid`] until `now + dual_validity_secs`.
    pub fn rotate_key(
        &mut self,
        new_seed: u64,
        now: DateTime<Utc>,
        dual_validity_secs: i64,
    ) -> Result<u64, KeyLifecycleError> {
        if dual_validity_secs <= 0 {
            return Err(KeyLifecycleError::InvalidDualValidityWindow);
        }

        let prev_epoch = self.active_epoch.ok_or(KeyLifecycleError::NoActiveKey)?;

        for entry in self.epochs.values_mut() {
            if matches!(entry.metadata.status, KeyStatus::RotatingDualValid { .. }) {
                entry.metadata.status = KeyStatus::Retired;
                entry.slot.wipe();
            }
        }

        let valid_until = now + Duration::seconds(dual_validity_secs);
        if let Some(prev_entry) = self.epochs.get_mut(&prev_epoch) {
            prev_entry.metadata.status = KeyStatus::RotatingDualValid { valid_until };
        }

        let new_epoch = prev_epoch + 1;
        let slot = SyntheticHsmSlot::from_seed(new_seed);
        let verifying_key = slot.verifying_key();
        let metadata = KeyMetadata {
            epoch: new_epoch,
            public_key_hex: hex::encode(verifying_key.as_bytes()),
            status: KeyStatus::Active,
            created_at: now,
        };

        self.epochs.insert(
            new_epoch,
            EpochEntry {
                metadata,
                verifying_key,
                slot,
            },
        );
        self.active_epoch = Some(new_epoch);
        Ok(new_epoch)
    }

    /// Signs `msg` exclusively with the single [`KeyStatus::Active`] epoch.
    pub fn sign(&self, msg: &[u8], _now: DateTime<Utc>) -> Result<(u64, [u8; 64]), KeyLifecycleError> {
        let epoch = self.active_epoch.ok_or(KeyLifecycleError::NoActiveKey)?;
        let sig = self.sign_with_epoch(epoch, msg)?;
        Ok((epoch, sig))
    }

    /// Signs `msg` using an explicit `epoch`, rejecting any non-`Active` epoch.
    pub fn sign_with_epoch(&self, epoch: u64, msg: &[u8]) -> Result<[u8; 64], KeyLifecycleError> {
        let entry = self
            .epochs
            .get(&epoch)
            .ok_or(KeyLifecycleError::EpochNotFound(epoch))?;

        match entry.metadata.status {
            KeyStatus::Active => entry
                .slot
                .sign(msg)
                .ok_or(KeyLifecycleError::KeyNotActiveForSigning(epoch)),
            KeyStatus::RotatingDualValid { .. } => {
                Err(KeyLifecycleError::KeyNotActiveForSigning(epoch))
            }
            KeyStatus::Retired => Err(KeyLifecycleError::EpochRetired(epoch)),
            KeyStatus::Revoked => Err(KeyLifecycleError::EpochRevoked(epoch)),
        }
    }

    /// Verifies `sig` over `msg` under `epoch` at timestamp `now` using strict Ed25519 verification.
    ///
    /// - [`KeyStatus::Active`] is accepted.
    /// - [`KeyStatus::RotatingDualValid`] is accepted only when `now <= valid_until`; otherwise
    ///   rejected with [`KeyLifecycleError::EpochRetired`].
    /// - [`KeyStatus::Retired`] is rejected with [`KeyLifecycleError::EpochRetired`].
    /// - [`KeyStatus::Revoked`] is rejected with [`KeyLifecycleError::EpochRevoked`].
    pub fn verify(
        &self,
        epoch: u64,
        msg: &[u8],
        sig: &[u8; 64],
        now: DateTime<Utc>,
    ) -> Result<(), KeyLifecycleError> {
        let entry = self
            .epochs
            .get(&epoch)
            .ok_or(KeyLifecycleError::EpochNotFound(epoch))?;

        match entry.metadata.status {
            KeyStatus::Active => {}
            KeyStatus::RotatingDualValid { valid_until } => {
                if now > valid_until {
                    return Err(KeyLifecycleError::EpochRetired(epoch));
                }
            }
            KeyStatus::Retired => return Err(KeyLifecycleError::EpochRetired(epoch)),
            KeyStatus::Revoked => return Err(KeyLifecycleError::EpochRevoked(epoch)),
        }

        let signature = Signature::from_bytes(sig);
        entry
            .verifying_key
            .verify_strict(msg, &signature)
            .map_err(|_| KeyLifecycleError::VerificationFailed)
    }

    /// Transitions expired [`KeyStatus::RotatingDualValid`] epochs (`now > valid_until`) to
    /// [`KeyStatus::Retired`] and wipes their HSM slot secret material.
    pub fn retire_expired(&mut self, now: DateTime<Utc>) -> usize {
        let mut retired = 0;
        for entry in self.epochs.values_mut() {
            if let KeyStatus::RotatingDualValid { valid_until } = entry.metadata.status {
                if now > valid_until {
                    entry.metadata.status = KeyStatus::Retired;
                    entry.slot.wipe();
                    retired += 1;
                }
            }
        }
        retired
    }

    /// Immediately transitions `epoch` to [`KeyStatus::Revoked`] and wipes its HSM slot material.
    pub fn revoke_epoch(&mut self, epoch: u64) -> Result<(), KeyLifecycleError> {
        let entry = self
            .epochs
            .get_mut(&epoch)
            .ok_or(KeyLifecycleError::EpochNotFound(epoch))?;

        entry.metadata.status = KeyStatus::Revoked;
        entry.slot.wipe();

        if self.active_epoch == Some(epoch) {
            self.active_epoch = None;
        }

        Ok(())
    }

    /// Returns the current [`KeyStatus`] of `epoch`, if present.
    pub fn epoch_status(&self, epoch: u64) -> Option<KeyStatus> {
        self.epochs.get(&epoch).map(|e| e.metadata.status)
    }

    /// Returns `true` if `epoch` exists and its [`SyntheticHsmSlot`] secret material is wiped.
    pub fn is_slot_wiped(&self, epoch: u64) -> bool {
        self.epochs
            .get(&epoch)
            .map(|e| e.slot.is_wiped())
            .unwrap_or(false)
    }

    /// Alias for [`Self::is_slot_wiped`] to observe HSM slot zeroization state.
    pub fn hsm_slot_wiped(&self, epoch: u64) -> bool {
        self.is_slot_wiped(epoch)
    }

    /// Returns the public [`KeyMetadata`] for `epoch`, if present.
    pub fn metadata(&self, epoch: u64) -> Option<&KeyMetadata> {
        self.epochs.get(&epoch).map(|e| &e.metadata)
    }

    /// Returns the currently active epoch identifier, if any.
    pub fn active_epoch(&self) -> Option<u64> {
        self.active_epoch
    }
}

/// Summary of the `GCEX-08` key lifecycle and FROST epoch rollover verification suite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KeyLifecycleSummary {
    pub seed: u64,
    pub epochs_rotated: usize,
    pub dual_window_verify_passed: bool,
    pub retired_epoch_rejected: bool,
    pub revoked_key_rejected: bool,
    pub active_only_signing_enforced: bool,
    pub frost_epoch_rollover_verified: bool,
}

impl KeyLifecycleSummary {
    /// Returns `true` when all lifecycle invariants passed and at least 2 rotations occurred.
    pub fn is_green(&self) -> bool {
        self.epochs_rotated >= 2
            && self.dual_window_verify_passed
            && self.retired_epoch_rejected
            && self.revoked_key_rejected
            && self.active_only_signing_enforced
            && self.frost_epoch_rollover_verified
    }
}

fn verify_frost_epoch_rollover(seed: u64) -> bool {
    let mut epoch1 = match FrostCustodyCluster::new_dkg(2, 3, seed ^ 0xF001_0001) {
        Ok(c) => c,
        Err(_) => return false,
    };
    let mut epoch2 = match FrostCustodyCluster::new_dkg(2, 3, seed ^ 0xF002_0002) {
        Ok(c) => c,
        Err(_) => return false,
    };

    let (Ok(pk1), Ok(pk2)) = (epoch1.group_public_key_hex(), epoch2.group_public_key_hex()) else {
        return false;
    };
    if pk1 == pk2 {
        return false;
    }

    let msg1 = b"GCEX-08-FROST-EPOCH-1-CHECKPOINT";
    let msg2 = b"GCEX-08-FROST-EPOCH-2-CHECKPOINT";

    let Ok(sig1) = epoch1.sign_message(&SessionId("gcex-08-frost-ep1".to_string()), msg1) else {
        return false;
    };
    let Ok(sig2) = epoch2.sign_message(&SessionId("gcex-08-frost-ep2".to_string()), msg2) else {
        return false;
    };

    epoch1.verify_signature(msg1, &sig1).is_ok()
        && epoch2.verify_signature(msg2, &sig2).is_ok()
        && epoch1.verify_signature(msg2, &sig2).is_err()
        && epoch2.verify_signature(msg1, &sig1).is_err()
}

/// Runs the deterministic `GCEX-08` key lifecycle, HSM wipe, and FROST epoch rollover suite.
pub fn run_key_lifecycle_suite(seed: u64) -> KeyLifecycleSummary {
    let t0 = DateTime::<Utc>::from_timestamp(1_700_000_000, 0)
        .expect("static Unix timestamp must be valid");
    let mut mgr = KeyLifecycleManager::new();

    let mut epochs_rotated = 0;
    let mut dual_window_verify_passed = false;
    let mut retired_epoch_rejected = false;
    let mut revoked_key_rejected = false;
    let mut dual_valid_sign_rejected = false;
    let mut retired_sign_rejected = false;
    let mut revoked_sign_rejected = false;
    let mut no_active_sign_rejected = false;

    if mgr.generate_initial_epoch(seed, t0).is_ok() {
        let msg1 = b"GCEX-08-EPOCH-1-INTENT";
        if let Ok((1, sig1)) = mgr.sign(msg1, t0) {
            let t1 = t0 + Duration::seconds(60);
            if mgr.rotate_key(seed.wrapping_add(1), t1, 120).is_ok() {
                epochs_rotated += 1;

                // Dual-valid epoch 1 must be rejected for signing while epoch 2 is active.
                dual_valid_sign_rejected = matches!(
                    mgr.sign_with_epoch(1, msg1),
                    Err(KeyLifecycleError::KeyNotActiveForSigning(1))
                );

                let msg2 = b"GCEX-08-EPOCH-2-INTENT";
                if let Ok((2, sig2)) = mgr.sign(msg2, t1) {
                    let t_inside = t1 + Duration::seconds(60);
                    dual_window_verify_passed = mgr.verify(1, msg1, &sig1, t_inside).is_ok()
                        && mgr.verify(2, msg2, &sig2, t_inside).is_ok();

                    let t_expired = t1 + Duration::seconds(121);
                    let retired_count = mgr.retire_expired(t_expired);
                    retired_epoch_rejected = retired_count == 1
                        && mgr.epoch_status(1) == Some(KeyStatus::Retired)
                        && mgr.is_slot_wiped(1)
                        && matches!(
                            mgr.verify(1, msg1, &sig1, t_expired),
                            Err(KeyLifecycleError::EpochRetired(1))
                        );
                    retired_sign_rejected = matches!(
                        mgr.sign_with_epoch(1, msg1),
                        Err(KeyLifecycleError::EpochRetired(1))
                    );

                    let t2 = t_expired + Duration::seconds(10);
                    if mgr.rotate_key(seed.wrapping_add(2), t2, 120).is_ok() {
                        epochs_rotated += 1;

                        let msg3 = b"GCEX-08-EPOCH-3-COMPROMISED";
                        if let Ok((3, sig3)) = mgr.sign(msg3, t2) {
                            if mgr.revoke_epoch(3).is_ok() {
                                revoked_key_rejected =
                                    mgr.epoch_status(3) == Some(KeyStatus::Revoked)
                                        && mgr.is_slot_wiped(3)
                                        && matches!(
                                            mgr.verify(3, msg3, &sig3, t2),
                                            Err(KeyLifecycleError::EpochRevoked(3))
                                        );
                                revoked_sign_rejected = matches!(
                                    mgr.sign_with_epoch(3, msg3),
                                    Err(KeyLifecycleError::EpochRevoked(3))
                                );
                                no_active_sign_rejected = matches!(
                                    mgr.sign(msg3, t2),
                                    Err(KeyLifecycleError::NoActiveKey)
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    let active_only_signing_enforced = dual_valid_sign_rejected
        && retired_sign_rejected
        && revoked_sign_rejected
        && no_active_sign_rejected;
    let frost_epoch_rollover_verified = verify_frost_epoch_rollover(seed);

    KeyLifecycleSummary {
        seed,
        epochs_rotated,
        dual_window_verify_passed,
        retired_epoch_rejected,
        revoked_key_rejected,
        active_only_signing_enforced,
        frost_epoch_rollover_verified,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_time() -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap()
    }

    #[test]
    fn initial_epoch_generation_and_duplicate_init_rejected() {
        let now = fixed_time();
        let mut mgr = KeyLifecycleManager::new();

        let epoch = mgr.generate_initial_epoch(100, now).unwrap();
        assert_eq!(epoch, 1);
        assert_eq!(mgr.active_epoch(), Some(1));
        assert_eq!(mgr.epoch_status(1), Some(KeyStatus::Active));
        assert!(!mgr.is_slot_wiped(1));

        let err = mgr.generate_initial_epoch(101, now).unwrap_err();
        assert!(matches!(err, KeyLifecycleError::AlreadyInitialized));
    }

    #[test]
    fn rotation_and_dual_validity_window_pass_inside_and_reject_after_expiry() {
        let t0 = fixed_time();
        let mut mgr = KeyLifecycleManager::new();
        mgr.generate_initial_epoch(200, t0).unwrap();

        let msg1 = b"epoch-1-payload";
        let (ep1, sig1) = mgr.sign(msg1, t0).unwrap();
        assert_eq!(ep1, 1);

        let t_rot = t0 + Duration::seconds(30);
        let err = mgr.rotate_key(201, t_rot, 0).unwrap_err();
        assert!(matches!(err, KeyLifecycleError::InvalidDualValidityWindow));

        let ep2 = mgr.rotate_key(201, t_rot, 60).unwrap();
        assert_eq!(ep2, 2);
        assert_eq!(mgr.active_epoch(), Some(2));
        assert_eq!(
            mgr.epoch_status(1),
            Some(KeyStatus::RotatingDualValid {
                valid_until: t_rot + Duration::seconds(60)
            })
        );
        assert_eq!(mgr.epoch_status(2), Some(KeyStatus::Active));

        // Inside dual-validity window (including exact boundary `now == valid_until`).
        assert!(mgr.verify(1, msg1, &sig1, t_rot + Duration::seconds(60)).is_ok());

        // Past dual-validity window (`now > valid_until`) is rejected as retired.
        let err = mgr
            .verify(1, msg1, &sig1, t_rot + Duration::seconds(61))
            .unwrap_err();
        assert!(matches!(err, KeyLifecycleError::EpochRetired(1)));
    }

    #[test]
    fn retire_expired_wipes_hsm_slot_and_rotation_retires_older_dual_valid() {
        let t0 = fixed_time();
        let mut mgr = KeyLifecycleManager::new();
        mgr.generate_initial_epoch(300, t0).unwrap();

        let t1 = t0 + Duration::seconds(10);
        mgr.rotate_key(301, t1, 50).unwrap();

        // Not yet expired at t1 + 50: retire_expired should retire 0 epochs.
        assert_eq!(mgr.retire_expired(t1 + Duration::seconds(50)), 0);
        assert!(!mgr.is_slot_wiped(1));

        // Expired at t1 + 51: transitions epoch 1 to Retired and wipes slot.
        assert_eq!(mgr.retire_expired(t1 + Duration::seconds(51)), 1);
        assert_eq!(mgr.epoch_status(1), Some(KeyStatus::Retired));
        assert!(mgr.is_slot_wiped(1));

        // Rotating again while epoch 2 is active and then rotating a third time must retire epoch 2.
        let t2 = t1 + Duration::seconds(60);
        mgr.rotate_key(302, t2, 100).unwrap();
        assert!(matches!(
            mgr.epoch_status(2),
            Some(KeyStatus::RotatingDualValid { .. })
        ));
        assert!(!mgr.is_slot_wiped(2));

        let t3 = t2 + Duration::seconds(10);
        mgr.rotate_key(303, t3, 100).unwrap();
        assert_eq!(mgr.epoch_status(2), Some(KeyStatus::Retired));
        assert!(mgr.is_slot_wiped(2));
        assert!(matches!(
            mgr.epoch_status(3),
            Some(KeyStatus::RotatingDualValid { .. })
        ));
        assert_eq!(mgr.epoch_status(4), Some(KeyStatus::Active));
    }

    #[test]
    fn immediate_revoke_epoch_wipes_slot_and_blocks_sign_and_verify() {
        let t0 = fixed_time();
        let mut mgr = KeyLifecycleManager::new();
        mgr.generate_initial_epoch(400, t0).unwrap();

        let msg = b"sensitive-settlement";
        let (_, sig) = mgr.sign(msg, t0).unwrap();
        assert!(mgr.verify(1, msg, &sig, t0).is_ok());

        mgr.revoke_epoch(1).unwrap();
        assert_eq!(mgr.epoch_status(1), Some(KeyStatus::Revoked));
        assert!(mgr.is_slot_wiped(1));
        assert!(mgr.hsm_slot_wiped(1));
        assert_eq!(mgr.active_epoch(), None);

        let verify_err = mgr.verify(1, msg, &sig, t0).unwrap_err();
        assert!(matches!(verify_err, KeyLifecycleError::EpochRevoked(1)));

        let sign_epoch_err = mgr.sign_with_epoch(1, msg).unwrap_err();
        assert!(matches!(sign_epoch_err, KeyLifecycleError::EpochRevoked(1)));

        let sign_err = mgr.sign(msg, t0).unwrap_err();
        assert!(matches!(sign_err, KeyLifecycleError::NoActiveKey));
    }

    #[test]
    fn active_only_signing_enforced_across_all_non_active_states() {
        let t0 = fixed_time();
        let mut mgr = KeyLifecycleManager::new();
        mgr.generate_initial_epoch(500, t0).unwrap();
        mgr.rotate_key(501, t0 + Duration::seconds(10), 30).unwrap();
        mgr.rotate_key(502, t0 + Duration::seconds(20), 30).unwrap();
        mgr.revoke_epoch(3).unwrap();

        // Epoch 1 is Retired, Epoch 2 is RotatingDualValid, Epoch 3 is Revoked.
        assert!(matches!(
            mgr.sign_with_epoch(1, b"msg"),
            Err(KeyLifecycleError::EpochRetired(1))
        ));
        assert!(matches!(
            mgr.sign_with_epoch(2, b"msg"),
            Err(KeyLifecycleError::KeyNotActiveForSigning(2))
        ));
        assert!(matches!(
            mgr.sign_with_epoch(3, b"msg"),
            Err(KeyLifecycleError::EpochRevoked(3))
        ));
        assert!(matches!(
            mgr.sign_with_epoch(99, b"msg"),
            Err(KeyLifecycleError::EpochNotFound(99))
        ));
    }

    #[test]
    fn deterministic_key_lifecycle_suite_is_green() {
        let summary = run_key_lifecycle_suite(20261214);
        assert!(
            summary.is_green(),
            "key lifecycle suite failed: {:?}",
            summary
        );
        assert_eq!(summary, run_key_lifecycle_suite(20261214));
    }
}
