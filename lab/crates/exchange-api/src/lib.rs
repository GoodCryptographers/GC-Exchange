//! GC-EXCHANGE Synthetic Exchange & Custody HTTP API (`axum` + `tokio`).
//!
//! Connects the double-entry ledger, signing-policy engine, FROST 2-of-3 custody signer,
//! and tamper-evident audit bus into a single vertical slice (`GCEX-001`).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
};
use chrono::Utc;
use crypto_harness::FrostCustodyCluster;
use ledger::{AccountKind, InMemoryAuditBus, InMemoryLedger, LedgerInvariantReport, Posting};
use serde::{Deserialize, Serialize};
use signing_policy::{
    IntentStatus, PolicyConfig, SignedWithdrawalReceipt, SigningPolicyEngine, WithdrawalIntent,
};

#[derive(Clone)]
pub struct AppState {
    pub ledger: InMemoryLedger,
    pub audit: InMemoryAuditBus,
    pub policy: Arc<Mutex<SigningPolicyEngine>>,
    pub frost: Arc<Mutex<FrostCustodyCluster>>,
}

impl AppState {
    pub fn new_synthetic(policy_config: PolicyConfig, frost_seed: u64) -> Self {
        let ledger = InMemoryLedger::new();
        ledger
            .create_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
            .expect("omnibus account created");
        ledger
            .create_account("escrow_withdraw_SYN_BTC", "SYN_BTC", AccountKind::Escrow)
            .expect("escrow account created");

        let cluster = FrostCustodyCluster::new_dkg(2, 3, frost_seed)
            .expect("synthetic 2-of-3 FROST DKG succeeds");

        Self {
            ledger,
            audit: InMemoryAuditBus::new(),
            policy: Arc::new(Mutex::new(SigningPolicyEngine::new(policy_config))),
            frost: Arc::new(Mutex::new(cluster)),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/v1/accounts", post(create_account))
        .route("/v1/deposits", post(deposit))
        .route("/v1/transfers", post(transfer))
        .route("/v1/withdrawals", post(request_withdrawal))
        .route("/v1/withdrawals/{intent_id}/approve", post(approve_withdrawal))
        .route("/v1/ledger/invariants", get(ledger_invariants))
        .with_state(state)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CreateAccountReq {
    pub account_id: String,
    pub asset: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DepositReq {
    pub idempotency_key: String,
    pub correlation_id: String,
    pub account_id: String,
    pub asset: String,
    pub amount_atomic: i128,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TransferReq {
    pub idempotency_key: String,
    pub correlation_id: String,
    pub from_account: String,
    pub to_account: String,
    pub amount_atomic: i128,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WithdrawalReq {
    pub idempotency_key: String,
    pub correlation_id: String,
    pub intent: WithdrawalIntent,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApproveReq {
    pub correlation_id: String,
    pub approver: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ApproveResp {
    pub intent_id: String,
    pub status: IntentStatus,
    pub receipt: Option<SignedWithdrawalReceipt>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InvariantsResp {
    pub ledger: LedgerInvariantReport,
    pub audit_chain_valid: bool,
    pub audit_event_count: usize,
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, Json(serde_json::json!({ "status": "ok", "mode": "synthetic-isolated" })))
}

async fn create_account(
    State(state): State<AppState>,
    Json(req): Json<CreateAccountReq>,
) -> impl IntoResponse {
    match state
        .ledger
        .create_account(&req.account_id, &req.asset, AccountKind::UserLiability)
    {
        Ok(acct) => {
            state.audit.append(
                format!("acct-{}", req.account_id),
                "ACCOUNT_CREATED",
                serde_json::to_string(&acct).unwrap_or_default(),
            );
            (StatusCode::CREATED, Json(serde_json::json!(acct)))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn deposit(
    State(state): State<AppState>,
    Json(req): Json<DepositReq>,
) -> impl IntoResponse {
    if req.amount_atomic <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "deposit amount must be positive" })),
        );
    }
    let omnibus = format!("sys_omnibus_{}", req.asset);
    match state.ledger.post_entry(
        req.idempotency_key,
        &req.correlation_id,
        "synthetic deposit",
        vec![
            Posting {
                account_id: omnibus,
                amount_atomic: -req.amount_atomic,
            },
            Posting {
                account_id: req.account_id,
                amount_atomic: req.amount_atomic,
            },
        ],
    ) {
        Ok(entry) => {
            state.audit.append(
                req.correlation_id,
                "DEPOSIT_POSTED",
                serde_json::to_string(&entry).unwrap_or_default(),
            );
            (StatusCode::OK, Json(serde_json::json!(entry)))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn transfer(
    State(state): State<AppState>,
    Json(req): Json<TransferReq>,
) -> impl IntoResponse {
    if req.amount_atomic <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "transfer amount must be positive" })),
        );
    }
    match state.ledger.post_entry(
        req.idempotency_key,
        &req.correlation_id,
        "synthetic internal transfer",
        vec![
            Posting {
                account_id: req.from_account,
                amount_atomic: -req.amount_atomic,
            },
            Posting {
                account_id: req.to_account,
                amount_atomic: req.amount_atomic,
            },
        ],
    ) {
        Ok(entry) => {
            state.audit.append(
                req.correlation_id,
                "TRANSFER_POSTED",
                serde_json::to_string(&entry).unwrap_or_default(),
            );
            (StatusCode::OK, Json(serde_json::json!(entry)))
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn request_withdrawal(
    State(state): State<AppState>,
    Json(req): Json<WithdrawalReq>,
) -> impl IntoResponse {
    // 1. Validate policy (allowlist, replay, atomic velocity cap) BEFORE locking funds.
    {
        let mut policy = state.policy.lock().expect("policy mutex poisoned");
        if let Err(e) = policy.submit_intent(req.intent.clone(), Utc::now()) {
            state.audit.append(
                &req.correlation_id,
                "WITHDRAWAL_POLICY_REJECTED",
                serde_json::json!({ "intent_id": req.intent.intent_id, "reason": e.to_string() })
                    .to_string(),
            );
            return (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    }

    // 2. Lock user funds into synthetic withdrawal escrow.
    let escrow = format!("escrow_withdraw_{}", req.intent.asset);
    match state.ledger.post_entry(
        req.idempotency_key,
        &req.correlation_id,
        format!("lock withdrawal {}", req.intent.intent_id),
        vec![
            Posting {
                account_id: req.intent.account_id.clone(),
                amount_atomic: -req.intent.amount_atomic,
            },
            Posting {
                account_id: escrow,
                amount_atomic: req.intent.amount_atomic,
            },
        ],
    ) {
        Ok(entry) => {
            state.audit.append(
                req.correlation_id,
                "WITHDRAWAL_REQUESTED",
                serde_json::json!({
                    "intent_id": req.intent.intent_id,
                    "intent_digest_hex": req.intent.digest_hex(),
                    "ledger_entry_id": entry.entry_id
                })
                .to_string(),
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "intent_id": req.intent.intent_id,
                    "intent_digest_hex": req.intent.digest_hex(),
                    "status": IntentStatus::Pending
                })),
            )
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": e.to_string() })),
        ),
    }
}

async fn approve_withdrawal(
    State(state): State<AppState>,
    Path(intent_id): Path<String>,
    Json(req): Json<ApproveReq>,
) -> impl IntoResponse {
    let mut policy = state.policy.lock().expect("policy mutex poisoned");
    let status = match policy.approve_intent(&intent_id, &req.approver) {
        Ok(s) => s,
        Err(e) => {
            state.audit.append(
                &req.correlation_id,
                "WITHDRAWAL_APPROVAL_REJECTED",
                serde_json::json!({ "intent_id": intent_id, "approver": req.approver, "reason": e.to_string() })
                    .to_string(),
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };

    state.audit.append(
        &req.correlation_id,
        "WITHDRAWAL_APPROVED_VOTE",
        serde_json::json!({ "intent_id": intent_id, "approver": req.approver, "status": status })
            .to_string(),
    );

    if status == IntentStatus::Approved {
        let mut frost = state.frost.lock().expect("frost mutex poisoned");
        match policy.sign_approved_intent(&intent_id, &mut frost, Utc::now()) {
            Ok(receipt) => {
                state.audit.append(
                    &req.correlation_id,
                    "WITHDRAWAL_FROST_SIGNED",
                    serde_json::to_string(&receipt).unwrap_or_default(),
                );
                return (
                    StatusCode::OK,
                    Json(serde_json::json!(ApproveResp {
                        intent_id,
                        status: IntentStatus::Signed,
                        receipt: Some(receipt),
                    })),
                );
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                );
            }
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!(ApproveResp {
            intent_id,
            status,
            receipt: None,
        })),
    )
}

async fn ledger_invariants(State(state): State<AppState>) -> impl IntoResponse {
    let ledger = state.ledger.verify_invariants();
    let events = state.audit.snapshot();
    let audit_chain_valid = state.audit.verify_chain();
    (
        StatusCode::OK,
        Json(InvariantsResp {
            ledger,
            audit_chain_valid,
            audit_event_count: events.len(),
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    use super::*;

    fn default_policy() -> PolicyConfig {
        PolicyConfig {
            allowed_destinations: BTreeSet::from(["syn_cold_vault_01".to_string()]),
            authorized_approvers: BTreeSet::from([
                "ops_alice".to_string(),
                "sec_bob".to_string(),
                "risk_carol".to_string(),
            ]),
            min_approvals: 2,
            velocity_cap_atomic: 10_000_000,
            velocity_window_secs: 3600,
        }
    }

    async fn post_json(app: &Router, uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn full_vertical_slice_deposit_withdrawal_quorum_frost_and_audit() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let app = build_router(state.clone());

        // 1. Create synthetic user account
        let (st, _) = post_json(
            &app,
            "/v1/accounts",
            serde_json::json!({ "account_id": "user_01", "asset": "SYN_BTC" }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        // 2. Synthetic deposit
        let (st, _) = post_json(
            &app,
            "/v1/deposits",
            serde_json::json!({
                "idempotency_key": "dep-1",
                "correlation_id": "corr-dep-1",
                "account_id": "user_01",
                "asset": "SYN_BTC",
                "amount_atomic": 500000
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        // 3. Request withdrawal
        let intent = WithdrawalIntent {
            intent_id: "wd-001".to_string(),
            account_id: "user_01".to_string(),
            asset: "SYN_BTC".to_string(),
            amount_atomic: 200_000,
            destination: "syn_cold_vault_01".to_string(),
            nonce: 1,
        };
        let (st, wd_json) = post_json(
            &app,
            "/v1/withdrawals",
            serde_json::json!({
                "idempotency_key": "wd-lock-1",
                "correlation_id": "corr-wd-1",
                "intent": intent
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(wd_json["intent_digest_hex"], intent.digest_hex());

        // 4. First approval (1-of-2 -> still Pending)
        let (st, a1) = post_json(
            &app,
            "/v1/withdrawals/wd-001/approve",
            serde_json::json!({ "correlation_id": "corr-wd-1", "approver": "ops_alice" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(a1["status"], "Pending");
        assert!(a1["receipt"].is_null());

        // 5. Second approval (2-of-2 -> Approved -> FROST Signed!)
        let (st, a2) = post_json(
            &app,
            "/v1/withdrawals/wd-001/approve",
            serde_json::json!({ "correlation_id": "corr-wd-1", "approver": "sec_bob" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(a2["status"], "Signed");
        let sig_hex = a2["receipt"]["signature_hex"].as_str().unwrap();
        let sig_bytes = hex::decode(sig_hex).unwrap();
        state
            .frost
            .lock()
            .unwrap()
            .verify_signature(&intent.digest(), &sig_bytes)
            .unwrap();

        // 6. Check invariants endpoint
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/v1/ledger/invariants")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let inv: InvariantsResp = serde_json::from_slice(&bytes).unwrap();
        assert!(inv.ledger.is_green());
        assert!(inv.audit_chain_valid);
        assert!(inv.audit_event_count >= 5);
    }
}
