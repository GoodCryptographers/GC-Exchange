//! GC-EXCHANGE Cryptographic Test Harness (`GCEX-01` & `GCEX-02`).
//!
//! Provides:
//! - Automated Wycheproof test vector execution for Ed25519 (`ed25519-dalek` strict mode)
//!   and ECDSA/secp256k1 (`k256`).
//! - Synthetic `t-of-n` FROST Ed25519 (RFC 9591) and FROST secp256k1 DKG, consume-on-sign
//!   single-use nonce state machine, and adversarial negative tests (nonce reuse, commitment
//!   tampering, corrupted share detection, sub-threshold signing rejection).

pub mod frost_secp256k1_signer;
pub mod frost_signer;
pub mod wycheproof_runner;

pub use frost_secp256k1_signer::{FrostSecp256k1Cluster, run_frost_secp256k1_security_suite};
pub use frost_signer::{
    FrostCustodyCluster, FrostError, FrostRunSummary, SessionId, run_frost_security_suite,
};
pub use wycheproof_runner::{
    WycheproofSuiteSummary, run_wycheproof_ecdsa_secp256k1, run_wycheproof_ed25519,
};
