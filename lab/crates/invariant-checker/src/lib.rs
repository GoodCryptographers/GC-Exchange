//! GC-EXCHANGE Automated Security-Invariant Checker (`GCEX-01`..`05`, `GCEX-10`).
//!
//! Uses deterministic seeded simulation and `proptest` property-based tests to verify:
//! 1. Ledger conservation of value (sum of all postings == 0, sum of all balances == 0).
//! 2. Non-negativity of all user and escrow accounts.
//! 3. Strict idempotency under duplicate keys.
//! 4. Policy velocity-cap & quorum enforcement under interleaved withdrawal flows.
//! 5. 1-to-1 cryptographic binding between approved intents and verified FROST signatures.
//! 6. Tamper-evident hash-chained audit-stream continuity.

use std::collections::BTreeSet;

use chrono::Utc;
use crypto_harness::FrostCustodyCluster;
use ledger::{AccountKind, InMemoryAuditBus, InMemoryLedger, LedgerInvariantReport, Posting};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use signing_policy::{IntentStatus, PolicyConfig, SigningPolicyEngine, WithdrawalIntent};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InvariantSuiteSummary {
    pub seed: u64,
    pub operations_executed: usize,
    pub ledger_report: LedgerInvariantReport,
    pub idempotency_verified: bool,
    pub velocity_cap_enforced: bool,
    pub frost_authorization_binding_verified: bool,
    pub audit_chain_valid: bool,
    pub audit_events_recorded: usize,
}

impl InvariantSuiteSummary {
    pub fn is_green(&self) -> bool {
        self.ledger_report.is_green()
            && self.idempotency_verified
            && self.velocity_cap_enforced
            && self.frost_authorization_binding_verified
            && self.audit_chain_valid
    }
}

/// Runs a deterministic seeded end-to-end invariant simulation across ledger, policy, FROST, and audit bus.
pub fn run_deterministic_invariant_simulation(seed: u64, operations: usize) -> InvariantSuiteSummary {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let ledger = InMemoryLedger::new();
    let audit = InMemoryAuditBus::new();

    ledger
        .create_account("sys_omnibus", "SYN_BTC", AccountKind::SystemOmnibus)
        .unwrap();
    ledger
        .create_account("escrow", "SYN_BTC", AccountKind::Escrow)
        .unwrap();

    let users = ["user_0", "user_1", "user_2", "user_3"];
    for u in users {
        ledger
            .create_account(u, "SYN_BTC", AccountKind::UserLiability)
            .unwrap();
    }

    let velocity_cap: i64 = 50_000;
    let mut policy = SigningPolicyEngine::new(PolicyConfig {
        allowed_destinations: BTreeSet::from(["syn_vault_allowlisted".to_string()]),
        authorized_approvers: BTreeSet::from(["appr_1".to_string(), "appr_2".to_string()]),
        min_approvals: 2,
        velocity_cap_atomic: velocity_cap,
        velocity_window_secs: 3600,
    });
    let mut frost = FrostCustodyCluster::new_dkg(2, 3, seed).unwrap();

    let mut idempotency_verified = true;
    let mut total_accepted_withdrawals: i64 = 0;
    let mut approved_intents: Vec<WithdrawalIntent> = Vec::new();
    let mut nonce_counter: u64 = 1;

    for i in 0..operations {
        let op = rng.gen_range(0..4);
        let u_from = users[rng.gen_range(0..users.len())];
        let u_to = users[rng.gen_range(0..users.len())];
        let amt = rng.gen_range(1..=10_000) as i128;
        let corr = format!("corr-{seed}-{i}");

        match op {
            0 => {
                // Synthetic deposit
                let key = format!("dep-{i}");
                let e1 = ledger
                    .post_entry(
                        &key,
                        &corr,
                        "sim deposit",
                        vec![
                            Posting {
                                account_id: "sys_omnibus".into(),
                                amount_atomic: -amt,
                            },
                            Posting {
                                account_id: u_from.into(),
                                amount_atomic: amt,
                            },
                        ],
                    )
                    .unwrap();
                // Duplicate idempotency replay must be a no-op
                let e2 = ledger
                    .post_entry(
                        &key,
                        &corr,
                        "sim deposit",
                        vec![
                            Posting {
                                account_id: "sys_omnibus".into(),
                                amount_atomic: -amt,
                            },
                            Posting {
                                account_id: u_from.into(),
                                amount_atomic: amt,
                            },
                        ],
                    )
                    .unwrap();
                if e1.entry_id != e2.entry_id {
                    idempotency_verified = false;
                }
                audit.append(&corr, "DEPOSIT", format!(r#"{{"amount":{amt}}}"#));
            }
            1 if u_from != u_to => {
                // Internal transfer (may fail cleanly with InsufficientBalance)
                let res = ledger.post_entry(
                    format!("xfer-{i}"),
                    &corr,
                    "sim transfer",
                    vec![
                        Posting {
                            account_id: u_from.into(),
                            amount_atomic: -amt,
                        },
                        Posting {
                            account_id: u_to.into(),
                            amount_atomic: amt,
                        },
                    ],
                );
                if res.is_ok() {
                    audit.append(&corr, "TRANSFER", format!(r#"{{"amount":{amt}}}"#));
                }
            }
            _ => {
                // Synthetic withdrawal attempt through policy + ledger escrow + FROST 2-of-3 signing
                let intent = WithdrawalIntent {
                    intent_id: format!("wd-{seed}-{i}"),
                    account_id: u_from.to_string(),
                    asset: "SYN_BTC".to_string(),
                    amount_atomic: i64::try_from(amt).unwrap_or(i64::MAX),
                    destination: "syn_vault_allowlisted".to_string(),
                    nonce: nonce_counter,
                };
                nonce_counter += 1;

                let bal = ledger.get_balance(u_from).unwrap();
                if bal >= amt && policy.submit_intent(intent.clone(), Utc::now()).is_ok() {
                    total_accepted_withdrawals = total_accepted_withdrawals
                        .checked_add(intent.amount_atomic)
                        .unwrap_or(i64::MAX);
                    ledger
                        .post_entry(
                            format!("wd-lock-{i}"),
                            &corr,
                            "sim withdrawal lock",
                            vec![
                                Posting {
                                    account_id: u_from.into(),
                                    amount_atomic: -amt,
                                },
                                Posting {
                                    account_id: "escrow".into(),
                                    amount_atomic: amt,
                                },
                            ],
                        )
                        .unwrap();

                    assert_eq!(
                        policy.approve_intent(&intent.intent_id, "appr_1").unwrap(),
                        IntentStatus::Pending
                    );
                    assert_eq!(
                        policy.approve_intent(&intent.intent_id, "appr_2").unwrap(),
                        IntentStatus::Approved
                    );
                    let receipt = policy
                        .sign_approved_intent(&intent.intent_id, &mut frost, Utc::now())
                        .unwrap();
                    audit.append(
                        &corr,
                        "WITHDRAWAL_SIGNED",
                        format!(r#"{{"intent_id":"{}","digest":"{}"}}"#, intent.intent_id, receipt.intent_digest_hex),
                    );
                    approved_intents.push(intent);
                }
            }
        }
    }

    // Verify every signed receipt matches its canonical intent digest & verifies under FROST group key.
    let mut frost_binding_ok = true;
    for intent in &approved_intents {
        match policy.get_record(&intent.intent_id).and_then(|r| r.receipt.as_ref()) {
            Some(receipt) => {
                let sig_bytes = hex::decode(&receipt.signature_hex).unwrap_or_default();
                if receipt.intent_digest_hex != intent.digest_hex()
                    || frost.verify_signature(&intent.digest(), &sig_bytes).is_err()
                {
                    frost_binding_ok = false;
                }
            }
            None => frost_binding_ok = false,
        }
    }

    let ledger_report = ledger.verify_invariants();
    let audit_events = audit.snapshot();
    let audit_chain_valid = audit.verify_chain();

    InvariantSuiteSummary {
        seed,
        operations_executed: operations,
        ledger_report,
        idempotency_verified,
        velocity_cap_enforced: total_accepted_withdrawals <= velocity_cap,
        frost_authorization_binding_verified: frost_binding_ok,
        audit_chain_valid,
        audit_events_recorded: audit_events.len(),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[derive(Debug, Clone)]
    enum LedgerOp {
        Deposit { user_idx: usize, amount: i128 },
        Transfer { from: usize, to: usize, amount: i128 },
        DuplicateLastDeposit,
    }

    fn op_strategy() -> impl Strategy<Value = LedgerOp> {
        prop_oneof![
            (0usize..4, 1i128..=100_000).prop_map(|(user_idx, amount)| LedgerOp::Deposit { user_idx, amount }),
            (0usize..4, 0usize..4, 1i128..=100_000).prop_map(|(from, to, amount)| LedgerOp::Transfer { from, to, amount }),
            Just(LedgerOp::DuplicateLastDeposit),
        ]
    }

    proptest! {
        #[test]
        fn proptest_ledger_conservation_and_non_negativity(ops in prop::collection::vec(op_strategy(), 1..80)) {
            let ledger = InMemoryLedger::new();
            ledger.create_account("sys_omnibus", "SYN_BTC", AccountKind::SystemOmnibus).unwrap();
            let users = ["u0", "u1", "u2", "u3"];
            for u in users {
                ledger.create_account(u, "SYN_BTC", AccountKind::UserLiability).unwrap();
            }

            let mut last_dep: Option<(String, String, i128)> = None;

            for (idx, op) in ops.into_iter().enumerate() {
                match op {
                    LedgerOp::Deposit { user_idx, amount } => {
                        let key = format!("dep-{idx}");
                        let acct = users[user_idx].to_string();
                        ledger.post_entry(
                            &key,
                            format!("c-{idx}"),
                            "dep",
                            vec![
                                Posting { account_id: "sys_omnibus".into(), amount_atomic: -amount },
                                Posting { account_id: acct.clone(), amount_atomic: amount },
                            ],
                        ).unwrap();
                        last_dep = Some((key, acct, amount));
                    }
                    LedgerOp::Transfer { from, to, amount } if from != to => {
                        let _ = ledger.post_entry(
                            format!("xfer-{idx}"),
                            format!("c-{idx}"),
                            "xfer",
                            vec![
                                Posting { account_id: users[from].into(), amount_atomic: -amount },
                                Posting { account_id: users[to].into(), amount_atomic: amount },
                            ],
                        );
                    }
                    LedgerOp::DuplicateLastDeposit => {
                        if let Some((key, acct, amount)) = &last_dep {
                            let before = ledger.get_balance(acct).unwrap();
                            ledger.post_entry(
                                key,
                                format!("c-{idx}"),
                                "dep-replay",
                                vec![
                                    Posting { account_id: "sys_omnibus".into(), amount_atomic: -*amount },
                                    Posting { account_id: acct.clone(), amount_atomic: *amount },
                                ],
                            ).unwrap();
                            let after = ledger.get_balance(acct).unwrap();
                            prop_assert_eq!(before, after);
                        }
                    }
                    _ => {}
                }

                let report = ledger.verify_invariants();
                prop_assert!(report.is_green(), "invariant violated: {:?}", report);
            }
        }

        #[test]
        fn proptest_canonical_intent_bijection(
            id1 in "[a-z0-9_-]{1,12}",
            acct1 in "[a-z0-9_-]{1,12}",
            id2 in "[a-z0-9_-]{1,12}",
            acct2 in "[a-z0-9_-]{1,12}",
        ) {
            prop_assume!((id1.as_str(), acct1.as_str()) != (id2.as_str(), acct2.as_str()));
            let a = WithdrawalIntent {
                intent_id: id1,
                account_id: acct1,
                asset: "SYN_BTC".into(),
                amount_atomic: 1000,
                destination: "syn_vault".into(),
                nonce: 1,
            };
            let b = WithdrawalIntent {
                intent_id: id2,
                account_id: acct2,
                asset: "SYN_BTC".into(),
                amount_atomic: 1000,
                destination: "syn_vault".into(),
                nonce: 1,
            };
            prop_assert_ne!(a.canonical_bytes(), b.canonical_bytes());
            prop_assert_ne!(a.digest(), b.digest());
        }
    }

    #[test]
    fn deterministic_end_to_end_simulation_is_green() {
        let summary = run_deterministic_invariant_simulation(20261214, 150);
        assert!(summary.is_green(), "simulation failed: {:?}", summary);
    }
}
