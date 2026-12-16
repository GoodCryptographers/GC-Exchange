use std::collections::BTreeSet;
use std::sync::OnceLock;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use exchange_api::{
    auth::{
        ApiAuthGuard, ApiKeyEntry, ApiScope, HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE,
        HEADER_TIMESTAMP_MS, sign_canonical_request,
    },
    DurableAppState, build_durable_authenticated_router,
};
use signing_policy::{PolicyConfig, WithdrawalIntent};
use sqlx::Row;
use tokio::sync::Mutex;
use tower::ServiceExt;

fn live_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}

fn auth_guard() -> ApiAuthGuard {
    let trade_key = signing_key();
    ApiAuthGuard::new(vec![ApiKeyEntry {
        key_id: "synthetic-trade".to_string(),
        verifying_key: trade_key.verifying_key(),
        scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade]),
    }])
}

fn policy() -> PolicyConfig {
    PolicyConfig {
        allowed_destinations: BTreeSet::from(["syn_cold_vault_01".to_string()]),
        authorized_approvers: BTreeSet::from(["ops_alice".to_string()]),
        min_approvals: 1,
        velocity_cap_atomic: 10_000_000,
        velocity_window_secs: 3600,
    }
}

fn withdraw_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x33; 32])
}

fn withdraw_auth_guard() -> ApiAuthGuard {
    let key = withdraw_signing_key();
    ApiAuthGuard::new(vec![ApiKeyEntry {
        key_id: "synthetic-withdraw".to_string(),
        verifying_key: key.verifying_key(),
        scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade, ApiScope::Withdraw]),
    }])
}

fn withdraw_policy() -> PolicyConfig {
    PolicyConfig {
        allowed_destinations: BTreeSet::from(["syn_cold_vault_01".to_string()]),
        authorized_approvers: BTreeSet::from(["ops_alice".to_string(), "sec_bob".to_string()]),
        min_approvals: 2,
        velocity_cap_atomic: 10_000_000,
        velocity_window_secs: 3600,
    }
}

async fn signed_post_as(
    app: &axum::Router,
    key_id: &str,
    key: &SigningKey,
    uri: &str,
    body: serde_json::Value,
    nonce: &str,
) -> (StatusCode, serde_json::Value) {
    let bytes = body.to_string().into_bytes();
    let timestamp_ms = Utc::now().timestamp_millis();
    let signature = sign_canonical_request(
        key,
        key_id,
        "POST",
        uri,
        None,
        &bytes,
        timestamp_ms,
        nonce,
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header(HEADER_KEY_ID, key_id)
                .header(HEADER_TIMESTAMP_MS, timestamp_ms.to_string())
                .header(HEADER_NONCE, nonce)
                .header(HEADER_SIGNATURE, signature)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
    (status, json)
}

async fn signed_post(
    app: &axum::Router,
    uri: &str,
    body: serde_json::Value,
    nonce: &str,
) -> (StatusCode, serde_json::Value) {
    let key = signing_key();
    signed_post_as(app, "synthetic-trade", &key, uri, body, nonce).await
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis"]
async fn durable_http_deposit_persists_and_reaches_audit_stream() {
    let _guard = live_test_lock().lock().await;
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab"
            .to_string()
    });
    let redis_url = std::env::var("REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:63799/0".to_string());

    let state = DurableAppState::new(
        &database_url,
        &redis_url,
        "gcex:audit:api-live-test",
        policy(),
        20261214,
    )
    .await
    .expect("durable state initializes");
    let app = build_durable_authenticated_router(state.clone(), auth_guard());

    let suffix = Utc::now().timestamp_millis();
    let account_id = format!("durable_api_{suffix}");
    let idempotency_key = format!("deposit-{suffix}");

    let (account_status, _) = signed_post(
        &app,
        "/v1/accounts",
        serde_json::json!({ "account_id": &account_id, "asset": "SYN_BTC" }),
        &format!("create-{suffix}"),
    )
    .await;
    assert_eq!(account_status, StatusCode::CREATED);

    let (deposit_status, _) = signed_post(
        &app,
        "/v1/deposits",
        serde_json::json!({
            "idempotency_key": idempotency_key,
            "correlation_id": format!("corr-{suffix}"),
            "account_id": account_id,
            "asset": "SYN_BTC",
            "amount_atomic": 5000,
        }),
        &format!("deposit-{suffix}"),
    )
    .await;
    assert_eq!(deposit_status, StatusCode::OK);

    for nonce in 0..4 {
        let (relay_status, relay) = signed_post(
            &app,
            "/v1/audit/relay",
            serde_json::json!({}),
            &format!("relay-{suffix}-{nonce}"),
        )
        .await;
        assert_eq!(relay_status, StatusCode::OK);
        if relay["delivered"].as_bool() == Some(false) {
            break;
        }
    }

    let pool = state.ledger.pool();
    let balance_row = sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
        .bind(&account_id)
        .fetch_one(&pool)
        .await
        .expect("account persisted");
    let balance: i64 = balance_row.get("balance_atomic");
    assert_eq!(balance, 5000);

    let pending = state.outbox.pending_count().await.expect("pending outbox count");
    assert_eq!(pending, 0);

    let events = state
        .redis_audit
        .snapshot()
        .await
        .expect("Redis audit snapshot");
    assert!(ledger::verify_audit_chain(&events));
    assert!(events.iter().any(|event| event.event_type == "ACCOUNT_CREATED"));
    assert!(events.iter().any(|event| event.event_type == "DEPOSIT_POSTED"));
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis"]
async fn durable_http_withdrawal_lifecycle_survives_state_restart() {
    let _guard = live_test_lock().lock().await;
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab"
            .to_string()
    });
    let redis_url = std::env::var("REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:63799/0".to_string());

    let suffix = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_millis());
    let stream_key = format!("gcex:audit:wd-live-test-{suffix}");
    let key = withdraw_signing_key();

    let state = DurableAppState::new(
        &database_url,
        &redis_url,
        &stream_key,
        withdraw_policy(),
        20261214,
    )
    .await
    .expect("durable state initializes");
    let app = build_durable_authenticated_router(state.clone(), withdraw_auth_guard());

    let account_id = format!("durable_wd_user_{suffix}");
    let intent_id = format!("wd-live-{suffix}");
    let corr_id = format!("corr-wd-{suffix}");

    // 1. Create synthetic user account & deposit 500_000.
    let (acct_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/accounts",
        serde_json::json!({ "account_id": &account_id, "asset": "SYN_BTC" }),
        &format!("wd-acct-{suffix}"),
    )
    .await;
    assert_eq!(acct_st, StatusCode::CREATED);

    let (dep_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/deposits",
        serde_json::json!({
            "idempotency_key": format!("wd-dep-{suffix}"),
            "correlation_id": format!("corr-dep-{suffix}"),
            "account_id": &account_id,
            "asset": "SYN_BTC",
            "amount_atomic": 500_000,
        }),
        &format!("wd-dep-{suffix}"),
    )
    .await;
    assert_eq!(dep_st, StatusCode::OK);

    // 2. Verify rejections: disallowed destination (403), unfunded amount (400),
    //    unauthorized approver (403), unknown intent (400).
    let bad_dest_intent = WithdrawalIntent {
        intent_id: format!("wd-bad-dest-{suffix}"),
        account_id: account_id.clone(),
        asset: "SYN_BTC".to_string(),
        amount_atomic: 100_000,
        destination: "untrusted_external_addr".to_string(),
        nonce: 10,
    };
    let (bad_dest_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/withdrawals",
        serde_json::json!({
            "idempotency_key": format!("idem-bad-dest-{suffix}"),
            "correlation_id": &corr_id,
            "intent": bad_dest_intent,
        }),
        &format!("wd-bad-dest-{suffix}"),
    )
    .await;
    assert_eq!(bad_dest_st, StatusCode::FORBIDDEN);

    let unfunded_intent = WithdrawalIntent {
        intent_id: format!("wd-unfunded-{suffix}"),
        account_id: account_id.clone(),
        asset: "SYN_BTC".to_string(),
        amount_atomic: 600_000,
        destination: "syn_cold_vault_01".to_string(),
        nonce: 11,
    };
    let (unfunded_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/withdrawals",
        serde_json::json!({
            "idempotency_key": format!("idem-unfunded-{suffix}"),
            "correlation_id": &corr_id,
            "intent": unfunded_intent,
        }),
        &format!("wd-unfunded-{suffix}"),
    )
    .await;
    assert_eq!(unfunded_st, StatusCode::BAD_REQUEST);

    let (unauth_app_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/{intent_id}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "mallory",
        }),
        &format!("wd-unauth-app-{suffix}"),
    )
    .await;
    assert_eq!(unauth_app_st, StatusCode::FORBIDDEN);

    let (unknown_app_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/unknown-intent-{suffix}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "ops_alice",
        }),
        &format!("wd-unknown-app-{suffix}"),
    )
    .await;
    assert_eq!(unknown_app_st, StatusCode::BAD_REQUEST);

    // 3. Submit valid withdrawal (201 CREATED).
    let valid_intent = WithdrawalIntent {
        intent_id: intent_id.clone(),
        account_id: account_id.clone(),
        asset: "SYN_BTC".to_string(),
        amount_atomic: 200_000,
        destination: "syn_cold_vault_01".to_string(),
        nonce: 1,
    };
    let (wd_st, wd_json) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/withdrawals",
        serde_json::json!({
            "idempotency_key": format!("idem-wd-{suffix}"),
            "correlation_id": &corr_id,
            "intent": &valid_intent,
        }),
        &format!("wd-req-{suffix}"),
    )
    .await;
    assert_eq!(wd_st, StatusCode::CREATED);
    assert_eq!(wd_json["intent_id"], intent_id);
    assert_eq!(wd_json["intent_digest_hex"], valid_intent.digest_hex());
    assert_eq!(wd_json["status"], "Pending");
    assert!(wd_json["ledger_entry_id"].as_str().is_some());

    let pool = state.ledger.pool();
    let intent_row = sqlx::query(
        "SELECT status, escrow_entry_id FROM withdrawal_intents WHERE intent_id = $1",
    )
    .bind(&intent_id)
    .fetch_one(&pool)
    .await
    .expect("withdrawal_intents row persisted");
    let persisted_status: String = intent_row.get("status");
    let escrow_entry_id: Option<uuid::Uuid> = intent_row.get("escrow_entry_id");
    assert_eq!(persisted_status, "Pending");
    assert!(escrow_entry_id.is_some());

    let bal_after_lock: i64 =
        sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
            .bind(&account_id)
            .fetch_one(&pool)
            .await
            .expect("user balance row")
            .get("balance_atomic");
    assert_eq!(bal_after_lock, 300_000);

    // 4. Replay of same intent_id and same (account_id, nonce) are both rejected without modifying balances.
    let replay_intent_id = WithdrawalIntent {
        intent_id: intent_id.clone(),
        account_id: account_id.clone(),
        asset: "SYN_BTC".to_string(),
        amount_atomic: 200_000,
        destination: "syn_cold_vault_01".to_string(),
        nonce: 2,
    };
    let (replay_id_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/withdrawals",
        serde_json::json!({
            "idempotency_key": format!("idem-wd-replay-id-{suffix}"),
            "correlation_id": &corr_id,
            "intent": replay_intent_id,
        }),
        &format!("wd-replay-id-{suffix}"),
    )
    .await;
    assert!(matches!(
        replay_id_st,
        StatusCode::CONFLICT | StatusCode::FORBIDDEN
    ));

    let replay_nonce_intent = WithdrawalIntent {
        intent_id: format!("wd-replay-nonce-{suffix}"),
        account_id: account_id.clone(),
        asset: "SYN_BTC".to_string(),
        amount_atomic: 200_000,
        destination: "syn_cold_vault_01".to_string(),
        nonce: 1,
    };
    let (replay_nonce_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        "/v1/withdrawals",
        serde_json::json!({
            "idempotency_key": format!("idem-wd-replay-nonce-{suffix}"),
            "correlation_id": &corr_id,
            "intent": replay_nonce_intent,
        }),
        &format!("wd-replay-nonce-{suffix}"),
    )
    .await;
    assert!(matches!(
        replay_nonce_st,
        StatusCode::CONFLICT | StatusCode::FORBIDDEN
    ));

    let bal_after_replays: i64 =
        sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
            .bind(&account_id)
            .fetch_one(&pool)
            .await
            .expect("user balance unchanged")
            .get("balance_atomic");
    assert_eq!(bal_after_replays, 300_000);

    // 5. Approve with ops_alice (1-of-2 -> Pending, receipt is null).
    let (app1_st, app1_json) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/{intent_id}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "ops_alice",
        }),
        &format!("wd-app1-{suffix}"),
    )
    .await;
    assert_eq!(app1_st, StatusCode::OK);
    assert_eq!(app1_json["status"], "Pending");
    assert!(app1_json["receipt"].is_null());

    // Duplicate approval by ops_alice is rejected (400).
    let (dup_app_st, _) = signed_post_as(
        &app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/{intent_id}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "ops_alice",
        }),
        &format!("wd-dup-app-{suffix}"),
    )
    .await;
    assert_eq!(dup_app_st, StatusCode::BAD_REQUEST);

    // 6. Simulate API restart with fresh DurableAppState and router.
    drop(app);
    drop(state);
    let restarted_state = DurableAppState::new(
        &database_url,
        &redis_url,
        &stream_key,
        withdraw_policy(),
        20261214,
    )
    .await
    .expect("restarted durable state initializes");
    let restarted_app =
        build_durable_authenticated_router(restarted_state.clone(), withdraw_auth_guard());

    // 7. Approve with sec_bob against fresh router -> Signed with receipt.signature_hex.
    let (app2_st, app2_json) = signed_post_as(
        &restarted_app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/{intent_id}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "sec_bob",
        }),
        &format!("wd-app2-{suffix}"),
    )
    .await;
    assert_eq!(app2_st, StatusCode::OK);
    assert_eq!(app2_json["status"], "Signed");
    let sig_hex = app2_json["receipt"]["signature_hex"]
        .as_str()
        .expect("signature_hex present");
    assert!(!sig_hex.is_empty());

    // 8. Verify PostgreSQL persisted Signed state, signature_hex, and receipt_json.
    let restarted_pool = restarted_state.ledger.pool();
    let signed_row = sqlx::query(
        "SELECT status, signature_hex, receipt_json FROM withdrawal_intents WHERE intent_id = $1",
    )
    .bind(&intent_id)
    .fetch_one(&restarted_pool)
    .await
    .expect("signed withdrawal row");
    let signed_status: String = signed_row.get("status");
    let db_sig_hex: Option<String> = signed_row.get("signature_hex");
    let db_receipt_json: Option<String> = signed_row.get("receipt_json");
    assert_eq!(signed_status, "Signed");
    assert_eq!(db_sig_hex.as_deref(), Some(sig_hex));
    assert!(db_receipt_json.is_some());

    // Third approval attempt after Signed fails (400).
    let (app3_st, _) = signed_post_as(
        &restarted_app,
        "synthetic-withdraw",
        &key,
        &format!("/v1/withdrawals/{intent_id}/approve"),
        serde_json::json!({
            "correlation_id": &corr_id,
            "approver": "ops_alice",
        }),
        &format!("wd-app3-{suffix}"),
    )
    .await;
    assert_eq!(app3_st, StatusCode::BAD_REQUEST);

    // 9. Drain all outbox rows via /v1/audit/relay and verify Redis stream & ledger invariants.
    for relay_idx in 0..64 {
        let (relay_st, relay_json) = signed_post_as(
            &restarted_app,
            "synthetic-withdraw",
            &key,
            "/v1/audit/relay",
            serde_json::json!({}),
            &format!("wd-relay-{suffix}-{relay_idx}"),
        )
        .await;
        assert_eq!(relay_st, StatusCode::OK);
        if relay_json["delivered"].as_bool() == Some(false) {
            break;
        }
    }

    let pending = restarted_state
        .outbox
        .pending_count()
        .await
        .expect("pending outbox count");
    assert_eq!(pending, 0);

    let events = restarted_state
        .redis_audit
        .snapshot()
        .await
        .expect("Redis audit snapshot");
    assert!(ledger::verify_audit_chain(&events));
    assert!(events
        .iter()
        .any(|e| e.event_type == "WITHDRAWAL_REQUESTED"));
    assert!(events
        .iter()
        .any(|e| e.event_type == "WITHDRAWAL_APPROVED_VOTE"));
    assert!(events
        .iter()
        .any(|e| e.event_type == "WITHDRAWAL_FROST_SIGNED"));

    let inv = restarted_state
        .ledger
        .verify_invariants()
        .await
        .expect("verify PostgreSQL ledger invariants");
    assert!(inv.is_green(), "PostgreSQL invariants failed: {inv:?}");
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis"]
async fn durable_shared_postgres_replay_blocks_cross_replica_replay() {
    let _guard = live_test_lock().lock().await;
    let database_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab"
            .to_string()
    });
    let redis_url = std::env::var("REDIS_URL")
        .unwrap_or_else(|_| "redis://127.0.0.1:63799/0".to_string());

    let suffix = Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp_millis());
    let stream_key = format!("gcex:audit:replay-live-test-{suffix}");

    let state = DurableAppState::new(
        &database_url,
        &redis_url,
        &stream_key,
        policy(),
        20261214,
    )
    .await
    .expect("durable state initializes");

    let guard_a = auth_guard().with_postgres_replay_store(state.ledger.pool());
    let guard_b = auth_guard().with_postgres_replay_store(state.ledger.pool());
    let replica_a = build_durable_authenticated_router(state.clone(), guard_a);
    let replica_b = build_durable_authenticated_router(state.clone(), guard_b);

    let key = signing_key();
    let account_id = format!("durable_replay_acct_{suffix}");
    let body_bytes = serde_json::json!({ "account_id": account_id, "asset": "SYN_BTC" })
        .to_string()
        .into_bytes();
    let timestamp_ms = Utc::now().timestamp_millis();
    let nonce = format!("cross-replica-nonce-{suffix}");
    let sig = sign_canonical_request(
        &key,
        "synthetic-trade",
        "POST",
        "/v1/accounts",
        None,
        &body_bytes,
        timestamp_ms,
        &nonce,
    );

    let req_a = Request::builder()
        .method("POST")
        .uri("/v1/accounts")
        .header("content-type", "application/json")
        .header(HEADER_KEY_ID, "synthetic-trade")
        .header(HEADER_TIMESTAMP_MS, timestamp_ms.to_string())
        .header(HEADER_NONCE, &nonce)
        .header(HEADER_SIGNATURE, &sig)
        .body(Body::from(body_bytes.clone()))
        .unwrap();
    let resp_a = replica_a.clone().oneshot(req_a).await.unwrap();
    assert_eq!(resp_a.status(), StatusCode::CREATED);

    // Replay the exact signed headers against Replica B; shared PostgreSQL replay store rejects it
    // with 401 UNAUTHORIZED (AuthError::ReplayDetected).
    let req_b_replay = Request::builder()
        .method("POST")
        .uri("/v1/accounts")
        .header("content-type", "application/json")
        .header(HEADER_KEY_ID, "synthetic-trade")
        .header(HEADER_TIMESTAMP_MS, timestamp_ms.to_string())
        .header(HEADER_NONCE, &nonce)
        .header(HEADER_SIGNATURE, &sig)
        .body(Body::from(body_bytes))
        .unwrap();
    let resp_b_replay = replica_b.clone().oneshot(req_b_replay).await.unwrap();
    assert_eq!(resp_b_replay.status(), StatusCode::UNAUTHORIZED);

    // A distinct nonce against Replica B still succeeds.
    let (fresh_status, _) = signed_post(
        &replica_b,
        "/v1/accounts",
        serde_json::json!({
            "account_id": format!("durable_replay_acct_b_{suffix}"),
            "asset": "SYN_BTC"
        }),
        &format!("fresh-nonce-b-{suffix}"),
    )
    .await;
    assert_eq!(fresh_status, StatusCode::CREATED);
}
