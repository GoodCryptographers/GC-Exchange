//! Concurrent multi-task stress tests for GC-EXCHANGE security invariants.
//!
//! - `H-005`: Concurrent double-entry ledger stress test (deposits, transfers,
//!   deliberate overdrafts, duplicate idempotency-key replays, and audit hash chain).
//! - `H-004`: Concurrent signing-policy velocity-cap race, replay & duplicate-approval
//!   rejection, and FROST 2-of-3 signature binding verification.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use crypto_harness::FrostCustodyCluster;
use ledger::{AccountKind, InMemoryAuditBus, InMemoryLedger, LedgerError, Posting};
use signing_policy::{
    IntentStatus, PolicyConfig, PolicyError, SigningPolicyEngine, WithdrawalIntent,
};
use tokio::sync::Barrier;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h005_concurrent_ledger_conservation_idempotency_and_audit_chain() {
    let ledger = InMemoryLedger::new();
    let audit = InMemoryAuditBus::new();

    ledger
        .create_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
        .expect("omnibus created");

    let users = ["user_0", "user_1", "user_2", "user_3", "user_4", "user_5"];
    for user in users {
        ledger
            .create_account(user, "SYN_BTC", AccountKind::UserLiability)
            .expect("user account created");
    }

    // Pre-seed deterministic shared idempotency keys that multiple tasks will race to replay.
    let shared_replay_keys: Vec<(String, String, i128)> = (0..4)
        .map(|i| {
            (
                format!("shared-dep-replay-{i}"),
                users[i % users.len()].to_string(),
                5_000 + (i as i128) * 1_000,
            )
        })
        .collect();

    let task_count: usize = 24;
    let barrier = Arc::new(Barrier::new(task_count));
    let shared_entry_ids: Arc<Mutex<HashMap<String, Vec<String>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let overdraft_rejections = Arc::new(Mutex::new(0usize));
    let conflict_rejections = Arc::new(Mutex::new(0usize));
    let expected_unique_deposits = Arc::new(Mutex::new(0i128));

    let mut handles = Vec::with_capacity(task_count);

    for task_id in 0..task_count {
        let ledger = ledger.clone();
        let audit = audit.clone();
        let barrier = Arc::clone(&barrier);
        let shared_replay_keys = shared_replay_keys.clone();
        let shared_entry_ids = Arc::clone(&shared_entry_ids);
        let overdraft_rejections = Arc::clone(&overdraft_rejections);
        let conflict_rejections = Arc::clone(&conflict_rejections);
        let expected_unique_deposits = Arc::clone(&expected_unique_deposits);

        handles.push(tokio::spawn(async move {
            barrier.wait().await;

            let user_from = users[task_id % users.len()];
            let user_to = users[(task_id + 1) % users.len()];

            // 1. Unique synthetic deposit per task + immediate duplicate replay.
            let unique_key = format!("dep-task-{task_id}");
            let dep_amount: i128 = 10_000 + (task_id as i128) * 250;
            let dep_postings = vec![
                Posting {
                    account_id: "sys_omnibus_SYN_BTC".into(),
                    amount_atomic: -dep_amount,
                },
                Posting {
                    account_id: user_from.into(),
                    amount_atomic: dep_amount,
                },
            ];
            let first = ledger
                .post_entry(
                    &unique_key,
                    format!("corr-dep-{task_id}"),
                    "concurrent synthetic deposit",
                    dep_postings.clone(),
                )
                .expect("unique deposit succeeds");
            {
                let mut total = expected_unique_deposits.lock().expect("mutex not poisoned");
                *total += dep_amount;
            }
            audit.append(
                format!("corr-dep-{task_id}"),
                "DEPOSIT_POSTED",
                format!(r#"{{"task":{task_id},"amount":{dep_amount}}}"#),
            );

            // Replay identical key + identical postings must return the exact same entry_id.
            let replay = ledger
                .post_entry(
                    &unique_key,
                    format!("corr-dep-replay-{task_id}"),
                    "concurrent deposit replay",
                    dep_postings,
                )
                .expect("idempotent replay returns original entry");
            assert_eq!(first.entry_id, replay.entry_id);

            // Replay same key with DIFFERENT postings must fail with IdempotencyConflict.
            let conflict = ledger.post_entry(
                &unique_key,
                format!("corr-dep-conflict-{task_id}"),
                "conflicting idempotency replay",
                vec![
                    Posting {
                        account_id: "sys_omnibus_SYN_BTC".into(),
                        amount_atomic: -(dep_amount + 1),
                    },
                    Posting {
                        account_id: user_from.into(),
                        amount_atomic: dep_amount + 1,
                    },
                ],
            );
            assert!(matches!(conflict, Err(LedgerError::IdempotencyConflict(_))));
            {
                let mut c = conflict_rejections.lock().expect("mutex not poisoned");
                *c += 1;
            }

            // 2. Concurrent race on shared idempotency keys across all tasks.
            for (shared_key, target_user, shared_amt) in &shared_replay_keys {
                let entry = ledger
                    .post_entry(
                        shared_key,
                        format!("corr-shared-{task_id}-{shared_key}"),
                        "raced shared idempotency deposit",
                        vec![
                            Posting {
                                account_id: "sys_omnibus_SYN_BTC".into(),
                                amount_atomic: -*shared_amt,
                            },
                            Posting {
                                account_id: target_user.clone(),
                                amount_atomic: *shared_amt,
                            },
                        ],
                    )
                    .expect("shared idempotent deposit succeeds");
                shared_entry_ids
                    .lock()
                    .expect("mutex not poisoned")
                    .entry(shared_key.clone())
                    .or_default()
                    .push(entry.entry_id.to_string());
            }

            // 3. Interleaved transfers (some succeed, some may hit InsufficientBalance).
            for round in 0..5 {
                let xfer_amt: i128 = 2_000 + (round as i128) * 500;
                let res = ledger.post_entry(
                    format!("xfer-{task_id}-{round}"),
                    format!("corr-xfer-{task_id}-{round}"),
                    "concurrent internal transfer",
                    vec![
                        Posting {
                            account_id: user_from.into(),
                            amount_atomic: -xfer_amt,
                        },
                        Posting {
                            account_id: user_to.into(),
                            amount_atomic: xfer_amt,
                        },
                    ],
                );
                match res {
                    Ok(_) => {
                        audit.append(
                            format!("corr-xfer-{task_id}-{round}"),
                            "TRANSFER_POSTED",
                            format!(r#"{{"task":{task_id},"round":{round},"amount":{xfer_amt}}}"#),
                        );
                    }
                    Err(LedgerError::InsufficientBalance { .. }) => {
                        let mut od = overdraft_rejections.lock().expect("mutex not poisoned");
                        *od += 1;
                    }
                    Err(other) => panic!("unexpected transfer error: {other}"),
                }
            }

            // 4. Deliberate overdraft attempt well beyond any possible balance.
            let huge_overdraft = ledger.post_entry(
                format!("overdraft-{task_id}"),
                format!("corr-od-{task_id}"),
                "deliberate overdraft attempt",
                vec![
                    Posting {
                        account_id: user_from.into(),
                        amount_atomic: -1_000_000_000,
                    },
                    Posting {
                        account_id: user_to.into(),
                        amount_atomic: 1_000_000_000,
                    },
                ],
            );
            assert!(
                matches!(huge_overdraft, Err(LedgerError::InsufficientBalance { .. })),
                "deliberate overdraft must be rejected"
            );
            {
                let mut od = overdraft_rejections.lock().expect("mutex not poisoned");
                *od += 1;
            }
            audit.append(
                format!("corr-od-{task_id}"),
                "OVERDRAFT_REJECTED",
                format!(r#"{{"task":{task_id},"account":"{user_from}"}}"#),
            );
        }));
    }

    for handle in handles {
        handle.await.expect("stress task panicked");
    }

    // Verify ledger conservation (sum == 0) and zero negative user accounts.
    let report = ledger.verify_invariants();
    assert!(report.is_green(), "ledger invariants failed: {report:?}");
    assert_eq!(report.total_balance_sum, 0);
    assert_eq!(report.total_postings_sum, 0);
    assert!(report.negative_user_accounts.is_empty());

    // Verify exact deduplication: omnibus balance equals -(unique deposits + one copy of each shared deposit).
    let shared_total: i128 = shared_replay_keys.iter().map(|(_, _, amt)| *amt).sum();
    let unique_total = *expected_unique_deposits.lock().expect("mutex not poisoned");
    let expected_total_supply = unique_total + shared_total;

    let omnibus_balance = ledger
        .get_balance("sys_omnibus_SYN_BTC")
        .expect("omnibus balance");
    assert_eq!(
        omnibus_balance, -expected_total_supply,
        "idempotency deduplication violated: omnibus={omnibus_balance}, expected=-{expected_total_supply}"
    );

    let mut user_sum: i128 = 0;
    for user in users {
        let bal = ledger.get_balance(user).expect("user balance");
        assert!(bal >= 0, "negative balance detected for {user}: {bal}");
        user_sum += bal;
    }
    assert_eq!(user_sum, expected_total_supply);

    // Every task racing on a shared idempotency key must have observed the exact same entry_id.
    let recorded_shared = shared_entry_ids.lock().expect("mutex not poisoned");
    for (shared_key, _, _) in &shared_replay_keys {
        let ids = recorded_shared
            .get(shared_key)
            .expect("shared key recorded");
        assert_eq!(ids.len(), task_count);
        let first_id = &ids[0];
        assert!(
            ids.iter().all(|id| id == first_id),
            "divergent entry_ids for shared idempotency key {shared_key}"
        );
    }

    assert!(*overdraft_rejections.lock().expect("mutex not poisoned") >= task_count);
    assert_eq!(
        *conflict_rejections.lock().expect("mutex not poisoned"),
        task_count
    );

    // Verify unbroken SHA-256 audit hash chain under concurrent appends.
    let events = audit.snapshot();
    assert!(
        events.len() >= task_count * 2,
        "expected at least {} audit events, got {}",
        task_count * 2,
        events.len()
    );
    assert!(audit.verify_chain(), "audit SHA-256 hash chain broken");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h004_concurrent_velocity_cap_replay_rejection_and_frost_binding() {
    let velocity_cap_atomic: i128 = 50_000;
    let config = PolicyConfig {
        allowed_destinations: BTreeSet::from(["syn_cold_vault_01".to_string()]),
        authorized_approvers: BTreeSet::from([
            "ops_alice".to_string(),
            "sec_bob".to_string(),
            "risk_carol".to_string(),
        ]),
        min_approvals: 2,
        velocity_cap_atomic,
        velocity_window_secs: 3600,
    };

    let policy = Arc::new(Mutex::new(SigningPolicyEngine::new(config)));
    let task_count: usize = 24;
    let submit_barrier = Arc::new(Barrier::new(task_count));
    let accepted_intents: Arc<Mutex<Vec<WithdrawalIntent>>> = Arc::new(Mutex::new(Vec::new()));
    let velocity_rejections = Arc::new(Mutex::new(0usize));
    let replay_rejections = Arc::new(Mutex::new(0usize));

    // Phase 1: 24 concurrent tasks race to submit withdrawals whose combined volume
    // (24 * 10_000 = 240_000) vastly exceeds velocity_cap_atomic (50_000).
    let mut submit_handles = Vec::with_capacity(task_count);
    for task_id in 0..task_count {
        let policy = Arc::clone(&policy);
        let barrier = Arc::clone(&submit_barrier);
        let accepted_intents = Arc::clone(&accepted_intents);
        let velocity_rejections = Arc::clone(&velocity_rejections);
        let replay_rejections = Arc::clone(&replay_rejections);

        submit_handles.push(tokio::spawn(async move {
            barrier.wait().await;

            // Every task submits a unique intent of 10_000 atomic units.
            let intent = WithdrawalIntent {
                intent_id: format!("wd-race-{task_id}"),
                account_id: format!("user_{}", task_id % 4),
                asset: "SYN_BTC".to_string(),
                amount_atomic: 10_000,
                destination: "syn_cold_vault_01".to_string(),
                nonce: (task_id as u64) + 1,
            };

            let submit_res = {
                let mut guard = policy.lock().expect("policy mutex poisoned");
                guard.submit_intent(intent.clone(), Utc::now()).map(|_| ())
            };

            match submit_res {
                Ok(()) => {
                    accepted_intents
                        .lock()
                        .expect("mutex not poisoned")
                        .push(intent.clone());

                    // Immediately attempt an exact replay of the accepted intent_id & (account, nonce).
                    let replay_res = {
                        let mut guard = policy.lock().expect("policy mutex poisoned");
                        guard.submit_intent(intent, Utc::now()).map(|_| ())
                    };
                    assert!(
                        matches!(replay_res, Err(PolicyError::ReplayDetected(_))),
                        "duplicate intent replay must be rejected, got {replay_res:?}"
                    );
                    *replay_rejections.lock().expect("mutex not poisoned") += 1;
                }
                Err(PolicyError::VelocityCapExceeded { .. }) => {
                    *velocity_rejections.lock().expect("mutex not poisoned") += 1;
                }
                Err(other) => panic!("unexpected submit error: {other}"),
            }

            // Also race a shared replay intent with fixed intent_id and (account, nonce)
            // using a tiny amount (1 atomic unit) to verify replay detection even if cap remains.
            let shared_replay = WithdrawalIntent {
                intent_id: "wd-shared-replay".to_string(),
                account_id: "user_replay".to_string(),
                asset: "SYN_BTC".to_string(),
                amount_atomic: 1,
                destination: "syn_cold_vault_01".to_string(),
                nonce: 9_999,
            };
            let shared_res = {
                let mut guard = policy.lock().expect("policy mutex poisoned");
                guard
                    .submit_intent(shared_replay.clone(), Utc::now())
                    .map(|_| ())
            };
            match shared_res {
                Ok(()) => {
                    accepted_intents
                        .lock()
                        .expect("mutex not poisoned")
                        .push(shared_replay);
                }
                Err(PolicyError::ReplayDetected(_)) => {
                    *replay_rejections.lock().expect("mutex not poisoned") += 1;
                }
                Err(PolicyError::VelocityCapExceeded { .. }) => {
                    *velocity_rejections.lock().expect("mutex not poisoned") += 1;
                }
                Err(other) => panic!("unexpected shared replay error: {other}"),
            }
        }));
    }

    for handle in submit_handles {
        handle.await.expect("submit task panicked");
    }

    let accepted = accepted_intents.lock().expect("mutex not poisoned").clone();
    let total_accepted_volume: i128 = accepted.iter().map(|i| i.amount_atomic).sum();

    assert!(
        total_accepted_volume > 0,
        "at least one withdrawal should be accepted within the velocity cap"
    );
    assert!(
        total_accepted_volume <= velocity_cap_atomic,
        "velocity cap breached: accepted={total_accepted_volume} > cap={velocity_cap_atomic}"
    );
    assert!(
        *velocity_rejections.lock().expect("mutex not poisoned") > 0,
        "excess withdrawal volume must trigger VelocityCapExceeded"
    );
    assert!(
        *replay_rejections.lock().expect("mutex not poisoned") >= accepted.len(),
        "duplicate intent replays must be rejected"
    );

    // Phase 2: Concurrent approval storm against every accepted intent.
    // Wave 2a: 8 concurrent tasks race with the SAME approver ("ops_alice") plus an unauthorized
    // approver ("rogue_mallory") while the intent is Pending, deterministically proving that
    // exactly 1 vote succeeds (Pending), 7 duplicate votes hit DuplicateApproval, and 1 hits
    // UnauthorizedApprover.
    // Wave 2b: Concurrent distinct approvers ("sec_bob", "risk_carol") plus duplicate "ops_alice"
    // race to finalize 2-of-3 quorum, proving exactly 1 transition to Approved.
    for intent in &accepted {
        let wave_a_attempts = [
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "ops_alice",
            "rogue_mallory",
        ];
        let wave_a_barrier = Arc::new(Barrier::new(wave_a_attempts.len()));
        let first_vote_ok = Arc::new(Mutex::new(0usize));
        let duplicate_count = Arc::new(Mutex::new(0usize));
        let unauthorized_count = Arc::new(Mutex::new(0usize));

        let mut wave_a_handles = Vec::with_capacity(wave_a_attempts.len());
        for approver in wave_a_attempts {
            let policy = Arc::clone(&policy);
            let barrier = Arc::clone(&wave_a_barrier);
            let intent_id = intent.intent_id.clone();
            let first_vote_ok = Arc::clone(&first_vote_ok);
            let duplicate_count = Arc::clone(&duplicate_count);
            let unauthorized_count = Arc::clone(&unauthorized_count);

            wave_a_handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let res = {
                    let mut guard = policy.lock().expect("policy mutex poisoned");
                    guard.approve_intent(&intent_id, approver)
                };
                match res {
                    Ok(IntentStatus::Pending) => {
                        *first_vote_ok.lock().expect("mutex not poisoned") += 1;
                    }
                    Err(PolicyError::DuplicateApproval(_, _)) => {
                        *duplicate_count.lock().expect("mutex not poisoned") += 1;
                    }
                    Err(PolicyError::UnauthorizedApprover(_)) => {
                        *unauthorized_count.lock().expect("mutex not poisoned") += 1;
                    }
                    other => panic!("unexpected wave 2a approval result: {other:?}"),
                }
            }));
        }

        for handle in wave_a_handles {
            handle.await.expect("wave 2a approval task panicked");
        }

        assert_eq!(
            *first_vote_ok.lock().expect("mutex not poisoned"),
            1,
            "exactly one ops_alice vote must succeed for {}",
            intent.intent_id
        );
        assert_eq!(
            *duplicate_count.lock().expect("mutex not poisoned"),
            7,
            "all 7 duplicate ops_alice votes must be strictly rejected"
        );
        assert_eq!(
            *unauthorized_count.lock().expect("mutex not poisoned"),
            1,
            "unauthorized approver must be rejected"
        );

        // Wave 2b: race distinct second approvers to reach 2-of-3 quorum.
        let wave_b_attempts = ["sec_bob", "sec_bob", "risk_carol", "ops_alice"];
        let wave_b_barrier = Arc::new(Barrier::new(wave_b_attempts.len()));
        let approved_transitions = Arc::new(Mutex::new(0usize));

        let mut wave_b_handles = Vec::with_capacity(wave_b_attempts.len());
        for approver in wave_b_attempts {
            let policy = Arc::clone(&policy);
            let barrier = Arc::clone(&wave_b_barrier);
            let intent_id = intent.intent_id.clone();
            let approved_transitions = Arc::clone(&approved_transitions);

            wave_b_handles.push(tokio::spawn(async move {
                barrier.wait().await;
                let res = {
                    let mut guard = policy.lock().expect("policy mutex poisoned");
                    guard.approve_intent(&intent_id, approver)
                };
                match res {
                    Ok(IntentStatus::Approved) => {
                        *approved_transitions.lock().expect("mutex not poisoned") += 1;
                    }
                    Err(PolicyError::DuplicateApproval(_, _))
                    | Err(PolicyError::InvalidState {
                        status: IntentStatus::Approved,
                        ..
                    }) => {}
                    other => panic!("unexpected wave 2b approval result: {other:?}"),
                }
            }));
        }

        for handle in wave_b_handles {
            handle.await.expect("wave 2b approval task panicked");
        }

        assert_eq!(
            *approved_transitions.lock().expect("mutex not poisoned"),
            1,
            "intent {} must transition to Approved exactly once",
            intent.intent_id
        );

        let guard = policy.lock().expect("policy mutex poisoned");
        let rec = guard.get_record(&intent.intent_id).expect("record exists");
        assert_eq!(rec.status, IntentStatus::Approved);
        assert_eq!(rec.approvers.len(), 2);
    }

    // Phase 3: FROST 2-of-3 signing and verification for every approved intent + replay rejection.
    let mut frost = FrostCustodyCluster::new_dkg(2, 3, 20261214).expect("FROST DKG succeeds");
    let mut guard = policy.lock().expect("policy mutex poisoned");

    for intent in &accepted {
        let receipt = guard
            .sign_approved_intent(&intent.intent_id, &mut frost, Utc::now())
            .expect("FROST 2-of-3 signing succeeds for approved intent");

        assert_eq!(receipt.intent_id, intent.intent_id);
        assert_eq!(receipt.intent_digest_hex, intent.digest_hex());
        assert_eq!(receipt.approvers.len(), 2);

        let sig_bytes = hex::decode(&receipt.signature_hex).expect("valid signature hex");
        frost
            .verify_signature(&intent.digest(), &sig_bytes)
            .expect("FROST signature verifies against canonical intent digest");

        // Second signing attempt on the same intent must be rejected (status is now Signed).
        let second_sign = guard.sign_approved_intent(&intent.intent_id, &mut frost, Utc::now());
        assert!(
            matches!(
                second_sign,
                Err(PolicyError::InvalidState {
                    status: IntentStatus::Signed,
                    ..
                })
            ),
            "re-signing an already signed intent must be rejected"
        );
    }

    assert_eq!(guard.signed_receipts().count(), accepted.len());
}
