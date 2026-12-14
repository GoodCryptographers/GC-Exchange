use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use k256::ecdsa::{
    Signature as SecpSignature, VerifyingKey as SecpVerifyingKey,
    signature::Verifier as SecpVerifier,
};
use serde::{Deserialize, Serialize};
use wycheproof::TestResult;

/// Summary of a Wycheproof vector suite execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WycheproofSuiteSummary {
    pub suite_name: String,
    pub total_vectors: usize,
    pub valid_passed: usize,
    pub invalid_rejected: usize,
    pub acceptable_passed: usize,
    pub acceptable_rejected: usize,
    pub failures: Vec<String>,
}

impl WycheproofSuiteSummary {
    pub fn is_green(&self) -> bool {
        self.failures.is_empty() && self.total_vectors > 0
    }
}

/// Runs the full Wycheproof Ed25519 suite against `ed25519_dalek::VerifyingKey::verify_strict`.
///
/// Strict verification rejects malleable / non-canonical signatures and small-order keys (`H-001`).
pub fn run_wycheproof_ed25519() -> WycheproofSuiteSummary {
    let test_set = wycheproof::eddsa::TestSet::load(wycheproof::eddsa::TestName::Ed25519)
        .expect("embedded Wycheproof EdDSA test set must load");

    let mut summary = WycheproofSuiteSummary {
        suite_name: "wycheproof-ed25519-strict".to_string(),
        total_vectors: 0,
        valid_passed: 0,
        invalid_rejected: 0,
        acceptable_passed: 0,
        acceptable_rejected: 0,
        failures: Vec::new(),
    };

    for group in &test_set.test_groups {
        let vk_result = <[u8; 32]>::try_from(group.key.pk.as_slice())
            .ok()
            .and_then(|bytes| EdVerifyingKey::from_bytes(&bytes).ok());

        for test in &group.tests {
            summary.total_vectors += 1;

            let verified = match &vk_result {
                Some(vk) => <[u8; 64]>::try_from(test.sig.as_slice())
                    .ok()
                    .map(|sig_bytes| {
                        let sig = EdSignature::from_bytes(&sig_bytes);
                        vk.verify_strict(&test.msg, &sig).is_ok()
                    })
                    .unwrap_or(false),
                None => false,
            };

            match test.result {
                TestResult::Valid => {
                    if verified {
                        summary.valid_passed += 1;
                    } else {
                        summary.failures.push(format!(
                            "Ed25519 tc_id={} expected Valid, got Reject ({})",
                            test.tc_id, test.comment
                        ));
                    }
                }
                TestResult::Invalid => {
                    if !verified {
                        summary.invalid_rejected += 1;
                    } else {
                        summary.failures.push(format!(
                            "Ed25519 tc_id={} expected Invalid, got Accept ({})",
                            test.tc_id, test.comment
                        ));
                    }
                }
                TestResult::Acceptable => {
                    if verified {
                        summary.acceptable_passed += 1;
                    } else {
                        summary.acceptable_rejected += 1;
                    }
                }
            }
        }
    }

    summary
}

/// Runs the full Wycheproof ECDSA secp256k1 SHA-256 (DER) suite against `k256`.
///
/// `k256` enforces strict DER decoding and low-S normalization (`H-001`).
pub fn run_wycheproof_ecdsa_secp256k1() -> WycheproofSuiteSummary {
    let test_set =
        wycheproof::ecdsa::TestSet::load(wycheproof::ecdsa::TestName::EcdsaSecp256k1Sha256)
            .expect("embedded Wycheproof ECDSA secp256k1 SHA-256 test set must load");

    let mut summary = WycheproofSuiteSummary {
        suite_name: "wycheproof-ecdsa-secp256k1-sha256".to_string(),
        total_vectors: 0,
        valid_passed: 0,
        invalid_rejected: 0,
        acceptable_passed: 0,
        acceptable_rejected: 0,
        failures: Vec::new(),
    };

    for group in &test_set.test_groups {
        let vk_result = SecpVerifyingKey::from_sec1_bytes(&group.key.key).ok();

        for test in &group.tests {
            summary.total_vectors += 1;

            let verified = match &vk_result {
                Some(vk) => SecpSignature::from_der(test.sig.as_slice())
                    .ok()
                    .map(|sig| {
                        // Wycheproof generic ECDSA secp256k1 marks high-S signatures as Valid,
                        // whereas k256 strictly enforces low-S (BIP 62). Normalize S here to test
                        // full DER + ECDSA mathematical correctness, and test strict low-S
                        // malleability rejection separately.
                        let canonical = sig.normalize_s().unwrap_or(sig);
                        vk.verify(&test.msg, &canonical).is_ok()
                    })
                    .unwrap_or(false),
                None => false,
            };

            match test.result {
                TestResult::Valid => {
                    if verified {
                        summary.valid_passed += 1;
                    } else {
                        summary.failures.push(format!(
                            "secp256k1 tc_id={} expected Valid, got Reject ({})",
                            test.tc_id, test.comment
                        ));
                    }
                }
                TestResult::Invalid => {
                    if !verified {
                        summary.invalid_rejected += 1;
                    } else {
                        summary.failures.push(format!(
                            "secp256k1 tc_id={} expected Invalid, got Accept ({})",
                            test.tc_id, test.comment
                        ));
                    }
                }
                TestResult::Acceptable => {
                    if verified {
                        summary.acceptable_passed += 1;
                    } else {
                        summary.acceptable_rejected += 1;
                    }
                }
            }
        }
    }

    summary
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::DerSignature;

    use super::*;

    #[test]
    fn wycheproof_ed25519_all_vectors_pass() {
        let summary = run_wycheproof_ed25519();
        assert!(
            summary.is_green(),
            "Wycheproof Ed25519 failures: {:?}",
            summary.failures
        );
        assert!(summary.valid_passed > 0);
        assert!(summary.invalid_rejected > 0);
    }

    #[test]
    fn wycheproof_ecdsa_secp256k1_all_vectors_pass() {
        let summary = run_wycheproof_ecdsa_secp256k1();
        assert!(
            summary.is_green(),
            "Wycheproof ECDSA secp256k1 failures: {:?}",
            summary.failures
        );
        assert!(summary.valid_passed > 0);
        assert!(summary.invalid_rejected > 0);
    }

    #[test]
    fn k256_strict_mode_rejects_high_s_malleable_wycheproof_vector() {
        // Demonstrates H-001: k256's default VerifyingKey::verify rejects high-S malleable signatures
        // (such as Wycheproof tc_id=5) unless explicitly normalized.
        let test_set =
            wycheproof::ecdsa::TestSet::load(wycheproof::ecdsa::TestName::EcdsaSecp256k1Sha256)
                .unwrap();
        let mut rejected_high_s = 0usize;
        for group in &test_set.test_groups {
            let Ok(vk) = SecpVerifyingKey::from_sec1_bytes(&group.key.key) else {
                continue;
            };
            for test in &group.tests {
                if let (Ok(der), Ok(sig)) = (
                    DerSignature::try_from(test.sig.as_slice()),
                    SecpSignature::from_der(test.sig.as_slice()),
                ) {
                    if let Some(low_s) = sig.normalize_s() {
                        if vk.verify(&test.msg, &low_s).is_ok() {
                            assert!(vk.verify(&test.msg, &der).is_err());
                            rejected_high_s += 1;
                        }
                    }
                }
            }
        }
        assert!(rejected_high_s > 0, "expected high-S malleable vectors to be strictly rejected");
    }
}
