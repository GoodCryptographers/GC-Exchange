//! Live Docker Compose PostgreSQL & Redis chaos integration tests (`H-005`, `H-010`).
//!
//! Marked `#[ignore]` so offline `cargo test --offline` runs without Docker.
//! Run against the isolated lab stack with:
//! `cargo test --offline -p ledger --test postgres_redis_chaos -- --ignored`

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ledger::{
    AccountKind, AuditEvent, LedgerError, Posting, PostgresLedger, RedisAuditBus,
    verify_audit_chain,
};
use redis::streams::StreamRangeReply;
use sqlx::{PgPool, Row};
use tokio::sync::Barrier;
use uuid::Uuid;

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab".into()
    })
}

fn redis_url() -> String {
    std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:63799/0".into())
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
async fn chaos_postgres_cyclic_lock_contention_deadlock_free() {
    let pool = PgPool::connect(&database_url()).await.expect("connect pg");
    let ledger = Arc::new(PostgresLedger::new(pool.clone()));
    ledger.run_migrations().await.expect("run migrations");

    let suffix = Uuid::new_v4().simple().to_string();
    let omni = format!("chaos_omni_{suffix}");
    let acct_a = format!("chaos_acct_a_{suffix}");
    let acct_b = format!("chaos_acct_b_{suffix}");

    ledger
        .create_account(&omni, "SYN_BTC", AccountKind::SystemOmnibus)
        .await
        .expect("create omnibus");
    ledger
        .create_account(&acct_a, "SYN_BTC", AccountKind::UserLiability)
        .await
        .expect("create acct_a");
    ledger
        .create_account(&acct_b, "SYN_BTC", AccountKind::UserLiability)
        .await
        .expect("create acct_b");

    let initial_fund: i128 = 1_000_000;
    for (idx, acct) in [&acct_a, &acct_b].iter().enumerate() {
        ledger
            .post_entry(
                &format!("seed-{suffix}-{idx}"),
                &format!("corr-seed-{suffix}-{idx}"),
                "initial synthetic funding",
                vec![
                    Posting {
                        account_id: omni.clone(),
                        amount_atomic: -initial_fund,
                    },
                    Posting {
                        account_id: (*acct).clone(),
                        amount_atomic: initial_fund,
                    },
                ],
            )
            .await
            .expect("seed funding succeeds");
    }

    let task_count: usize = 16;
    let barrier = Arc::new(Barrier::new(task_count));
    let mut handles = Vec::with_capacity(task_count);

    for task_id in 0..task_count {
        let ledger = Arc::clone(&ledger);
        let barrier = Arc::clone(&barrier);
        let acct_a = acct_a.clone();
        let acct_b = acct_b.clone();
        let suffix = suffix.clone();

        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let amt = 100 + (task_id as i128) * 10;
            // Alternate A -> B and B -> A posting order to maximize lock contention.
            let postings = if task_id % 2 == 0 {
                vec![
                    Posting {
                        account_id: acct_a,
                        amount_atomic: -amt,
                    },
                    Posting {
                        account_id: acct_b,
                        amount_atomic: amt,
                    },
                ]
            } else {
                vec![
                    Posting {
                        account_id: acct_b,
                        amount_atomic: -amt,
                    },
                    Posting {
                        account_id: acct_a,
                        amount_atomic: amt,
                    },
                ]
            };

            ledger
                .post_entry(
                    &format!("cyclic-{suffix}-{task_id}"),
                    &format!("corr-cyclic-{suffix}-{task_id}"),
                    "concurrent cyclic transfer",
                    postings,
                )
                .await
        }));
    }

    let mut net_a_delta: i128 = 0;
    for task_id in 0..task_count {
        let amt = 100 + (task_id as i128) * 10;
        if task_id % 2 == 0 {
            net_a_delta -= amt;
        } else {
            net_a_delta += amt;
        }
    }

    for (idx, handle) in handles.into_iter().enumerate() {
        let res = handle.await.expect("task joined");
        assert!(
            res.is_ok(),
            "task {idx} failed under cyclic lock contention (expected zero deadlocks): {res:?}"
        );
    }

    let bal_a: i64 = sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
        .bind(&acct_a)
        .fetch_one(&pool)
        .await
        .expect("fetch bal_a")
        .get("balance_atomic");
    let bal_b: i64 = sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
        .bind(&acct_b)
        .fetch_one(&pool)
        .await
        .expect("fetch bal_b")
        .get("balance_atomic");

    assert_eq!(i128::from(bal_a), initial_fund + net_a_delta);
    assert_eq!(i128::from(bal_b), initial_fund - net_a_delta);

    let report = ledger.verify_invariants().await.expect("verify invariants");
    assert!(report.is_green(), "PostgreSQL invariants failed: {report:?}");
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
async fn chaos_postgres_idempotent_retry_storm() {
    let pool = PgPool::connect(&database_url()).await.expect("connect pg");
    let ledger = Arc::new(PostgresLedger::new(pool.clone()));
    ledger.run_migrations().await.expect("run migrations");

    let suffix = Uuid::new_v4().simple().to_string();
    let omni = format!("storm_omni_{suffix}");
    let target = format!("storm_user_{suffix}");
    let shared_idem_key = format!("storm-idem-{suffix}");
    let credit_amount: i128 = 50_000;

    ledger
        .create_account(&omni, "SYN_BTC", AccountKind::SystemOmnibus)
        .await
        .expect("create omnibus");
    ledger
        .create_account(&target, "SYN_BTC", AccountKind::UserLiability)
        .await
        .expect("create user");

    let task_count: usize = 16;
    let barrier = Arc::new(Barrier::new(task_count));
    let mut handles = Vec::with_capacity(task_count);

    for task_id in 0..task_count {
        let ledger = Arc::clone(&ledger);
        let barrier = Arc::clone(&barrier);
        let omni = omni.clone();
        let target = target.clone();
        let idem_key = shared_idem_key.clone();
        let suffix = suffix.clone();

        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            let postings = vec![
                Posting {
                    account_id: omni,
                    amount_atomic: -credit_amount,
                },
                Posting {
                    account_id: target,
                    amount_atomic: credit_amount,
                },
            ];

            // Under PostgreSQL READ COMMITTED, concurrent callers racing the first insert
            // before commit hit the UNIQUE(idempotency_key) constraint; retrying immediately
            // observes the committed entry and returns the identical entry_id.
            let mut last_err = None;
            for _ in 0..8 {
                match ledger
                    .post_entry(
                        &idem_key,
                        &format!("corr-storm-{suffix}-{task_id}"),
                        "idempotent retry storm credit",
                        postings.clone(),
                    )
                    .await
                {
                    Ok(entry) => return entry.entry_id,
                    Err(LedgerError::Database(msg))
                        if msg.contains("duplicate key") || msg.contains("23505") =>
                    {
                        last_err = Some(msg);
                        tokio::task::yield_now().await;
                    }
                    Err(other) => panic!("unexpected error in retry storm task {task_id}: {other}"),
                }
            }
            panic!(
                "retry storm task {task_id} exhausted retries after unique-key race: {last_err:?}"
            );
        }));
    }

    let mut entry_ids = HashSet::new();
    for handle in handles {
        let entry_id = handle.await.expect("task joined");
        entry_ids.insert(entry_id);
    }

    assert_eq!(
        entry_ids.len(),
        1,
        "all 16 concurrent callers must resolve to the exact same entry_id: {entry_ids:?}"
    );

    let final_bal: i64 = sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
        .bind(&target)
        .fetch_one(&pool)
        .await
        .expect("fetch user balance")
        .get("balance_atomic");
    assert_eq!(
        i128::from(final_bal),
        credit_amount,
        "expected exact single credit despite 16-way concurrent retry storm"
    );

    let report = ledger.verify_invariants().await.expect("verify invariants");
    assert!(report.is_green(), "PostgreSQL invariants failed: {report:?}");
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
async fn chaos_redis_audit_stream_roundtrip_and_chain_verification() {
    let url = redis_url();
    let suffix = Uuid::new_v4().simple().to_string();
    let stream_key = format!("gcex:audit:chaos:{suffix}");

    let bus = RedisAuditBus::new(&url, &stream_key).expect("create redis audit bus");
    let specs = [
        ("corr-1", "ACCOUNT_CREATED", r#"{"account":"user_01"}"#),
        ("corr-1", "DEPOSIT_POSTED", r#"{"amount":500000}"#),
        ("corr-2", "WITHDRAWAL_REQUESTED", r#"{"intent":"wd-1"}"#),
        ("corr-2", "WITHDRAWAL_FROST_SIGNED", r#"{"quorum":"2-of-3"}"#),
    ];

    let mut published = Vec::with_capacity(specs.len());
    for (corr, ev_type, payload) in specs {
        let ev = bus
            .append(&format!("{corr}-{suffix}"), ev_type, payload)
            .await
            .expect("append audit event to redis stream");
        published.push(ev);
    }

    let client = redis::Client::open(url.as_str()).expect("open redis client");
    let mut conn = client
        .get_multiplexed_async_connection()
        .await
        .expect("connect redis");

    let reply: StreamRangeReply = redis::cmd("XRANGE")
        .arg(&stream_key)
        .arg("-")
        .arg("+")
        .query_async(&mut conn)
        .await
        .expect("XRANGE audit stream");

    assert_eq!(reply.ids.len(), published.len());

    let mut roundtripped = Vec::with_capacity(reply.ids.len());
    for item in &reply.ids {
        let seq_str: String = item.get("seq").expect("seq field");
        let seq: u64 = seq_str.parse().expect("parse seq u64");
        let correlation_id: String = item.get("correlation_id").expect("correlation_id field");
        let event_type: String = item.get("event_type").expect("event_type field");
        let payload_json: String = item.get("payload_json").expect("payload_json field");
        let prev_hash: String = item.get("prev_hash").expect("prev_hash field");
        let entry_hash: String = item.get("entry_hash").expect("entry_hash field");
        let ts_str: String = item.get("timestamp").expect("timestamp field");
        let timestamp: DateTime<Utc> = DateTime::parse_from_rfc3339(&ts_str)
            .expect("parse RFC3339 timestamp")
            .with_timezone(&Utc);

        roundtripped.push(AuditEvent {
            seq,
            correlation_id,
            event_type,
            payload_json,
            prev_hash,
            entry_hash,
            timestamp,
        });
    }

    for (expected, actual) in published.iter().zip(roundtripped.iter()) {
        assert_eq!(expected.seq, actual.seq);
        assert_eq!(expected.correlation_id, actual.correlation_id);
        assert_eq!(expected.event_type, actual.event_type);
        assert_eq!(expected.payload_json, actual.payload_json);
        assert_eq!(expected.prev_hash, actual.prev_hash);
        assert_eq!(expected.entry_hash, actual.entry_hash);
    }

    assert!(
        verify_audit_chain(&roundtripped),
        "roundtripped Redis Streams audit chain failed SHA-256 verification"
    );

    let mut tampered = roundtripped.clone();
    tampered[1].payload_json = r#"{"amount":999999999}"#.to_string();
    assert!(
        !verify_audit_chain(&tampered),
        "tampered audit chain unexpectedly passed verification"
    );
}
