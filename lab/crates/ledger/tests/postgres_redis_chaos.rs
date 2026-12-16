//! Live Docker Compose PostgreSQL & Redis chaos integration tests (`H-005`, `H-010`).
//!
//! Marked `#[ignore]` so offline `cargo test --offline` runs without Docker.
//! Run against the isolated lab stack with:
//! `cargo test --offline -p ledger --test postgres_redis_chaos -- --ignored`

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ledger::{
    AccountKind, AuditEvent, Posting, PostgresAuditOutbox, PostgresLedger, RedisAuditBus,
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
            let postings = if task_id.is_multiple_of(2) {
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
        if task_id.is_multiple_of(2) {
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

            // Pg advisory xact lock serializes concurrent callers for the same idempotency_key
            // so a single call succeeds cleanly with zero 23505 unique-violation errors.
            ledger
                .post_entry(
                    &idem_key,
                    &format!("corr-storm-{suffix}-{task_id}"),
                    "idempotent retry storm credit",
                    postings,
                )
                .await
                .unwrap_or_else(|e| panic!("unexpected error in retry storm task {task_id}: {e}"))
        }));
    }

    let mut entry_ids = HashSet::new();
    let mut correlations = HashSet::new();
    let mut descriptions = HashSet::new();
    let mut postings_sets = HashSet::new();
    for handle in handles {
        let entry = handle.await.expect("task joined");
        entry_ids.insert(entry.entry_id);
        correlations.insert(entry.correlation_id);
        descriptions.insert(entry.description);
        let pairs: Vec<(String, i128)> = entry
            .postings
            .into_iter()
            .map(|p| (p.account_id, p.amount_atomic))
            .collect();
        postings_sets.insert(pairs);
    }

    assert_eq!(
        entry_ids.len(),
        1,
        "all 16 concurrent callers must resolve to the exact same entry_id: {entry_ids:?}"
    );
    assert_eq!(
        correlations.len(),
        1,
        "all 16 concurrent callers must receive persisted correlation_id: {correlations:?}"
    );
    assert_eq!(descriptions.len(), 1);
    assert_eq!(postings_sets.len(), 1);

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

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
async fn chaos_redis_audit_stream_recovery_across_restart() {
    let url = redis_url();
    let suffix = Uuid::new_v4().simple().to_string();
    let stream_key = format!("gcex:audit:recover:{suffix}");

    let bus1 = RedisAuditBus::new(&url, &stream_key).expect("create initial redis audit bus");
    let ev1 = bus1
        .append("corr-rec-1", "ACCOUNT_CREATED", r#"{"account":"user_rec"}"#)
        .await
        .expect("append ev1");
    let ev2 = bus1
        .append("corr-rec-2", "DEPOSIT_POSTED", r#"{"amount":1000}"#)
        .await
        .expect("append ev2");
    drop(bus1);

    let bus2 = RedisAuditBus::new(&url, &stream_key).expect("create restarted redis audit bus");
    let (rec_seq, rec_hash) = bus2
        .recover_from_stream()
        .await
        .expect("recover from stream tail");
    assert_eq!(rec_seq, 2);
    assert_eq!(rec_hash, ev2.entry_hash);

    let ev3 = bus2
        .append("corr-rec-3", "WITHDRAWAL_REQUESTED", r#"{"amount":250}"#)
        .await
        .expect("append ev3 after recovery");
    assert_eq!(ev3.seq, 3);
    assert_eq!(ev3.prev_hash, ev2.entry_hash);

    let ev4 = bus2
        .append("corr-rec-4", "WITHDRAWAL_FROST_SIGNED", r#"{"quorum":"2-of-3"}"#)
        .await
        .expect("append ev4 after recovery");
    assert_eq!(ev4.seq, 4);
    assert_eq!(ev4.prev_hash, ev3.entry_hash);

    let chain = vec![ev1, ev2, ev3, ev4];
    assert!(verify_audit_chain(&chain));
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
async fn chaos_multi_replica_outbox_relay_preserves_hash_chain() {
    let pool = PgPool::connect(&database_url()).await.expect("connect pg");
    let ledger = PostgresLedger::new(pool.clone());
    ledger.run_migrations().await.expect("run migrations");

    let r_url = redis_url();
    let suffix = Uuid::new_v4().simple().to_string();
    let stream_key = format!("gcex:audit:multi-replica:{suffix}");

    // Drain any stale undelivered rows left by prior aborted runs into an isolated scratch stream
    // so our 12 newly inserted rows map cleanly to the test stream.
    let pre_outbox = PostgresAuditOutbox::new(pool.clone());
    let scratch_redis = RedisAuditBus::new(&r_url, format!("gcex:audit:scratch:{suffix}"))
        .expect("create scratch redis bus");
    while pre_outbox
        .deliver_one(&scratch_redis)
        .await
        .expect("drain stale outbox")
    {}

    for i in 0..12 {
        ledger
            .append_audit_outbox(
                &format!("multi-{suffix}-{i}"),
                "MULTI_REPLICA_EVENT",
                &serde_json::json!({ "idx": i, "suffix": suffix }).to_string(),
            )
            .await
            .expect("insert outbox row");
    }

    let outbox_a = Arc::new(PostgresAuditOutbox::new(pool.clone()));
    let outbox_b = Arc::new(PostgresAuditOutbox::new(pool.clone()));
    let redis_a = Arc::new(RedisAuditBus::new(&r_url, &stream_key).expect("create redis_a"));
    let redis_b = Arc::new(RedisAuditBus::new(&r_url, &stream_key).expect("create redis_b"));

    let barrier = Arc::new(Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let oa = Arc::clone(&outbox_a);
    let ra = Arc::clone(&redis_a);
    let h1 = tokio::spawn(async move {
        b1.wait().await;
        let mut count = 0usize;
        while oa.deliver_one(&ra).await.expect("replica A deliver_one") {
            count += 1;
        }
        count
    });

    let b2 = Arc::clone(&barrier);
    let ob = Arc::clone(&outbox_b);
    let rb = Arc::clone(&redis_b);
    let h2 = tokio::spawn(async move {
        b2.wait().await;
        let mut count = 0usize;
        while ob.deliver_one(&rb).await.expect("replica B deliver_one") {
            count += 1;
        }
        count
    });

    let delivered_a = h1.await.expect("replica A joined");
    let delivered_b = h2.await.expect("replica B joined");
    assert_eq!(delivered_a + delivered_b, 12);

    assert_eq!(
        outbox_a.pending_count().await.expect("pending count"),
        0
    );

    let events = redis_a.snapshot().await.expect("snapshot stream");
    assert_eq!(events.len(), 12);
    assert!(
        verify_audit_chain(&events),
        "multi-replica outbox relay broke Redis SHA-256 hash chain"
    );
}
