//! GC-EXCHANGE Synthetic Exchange & Custody HTTP API (`axum` + `tokio`).
//!
//! Connects the double-entry ledger, signing-policy engine, FROST 2-of-3 custody signer,
//! and tamper-evident audit bus into a single vertical slice (`GCEX-001`).

use std::sync::{Arc, Mutex};

pub mod auth;
pub mod binance;

use auth::{ApiAuthGuard, ApiScope, require_scope_middleware};
use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware,
    extract::Request,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use crypto_harness::{FrostCustodyCluster, SessionId};
use ledger::{
    AccountKind, DurableWithdrawalRequest, InMemoryAuditBus, InMemoryLedger, LedgerError,
    LedgerInvariantReport, Posting, PostgresAuditOutbox, PostgresLedger, RedisAuditBus,
    verify_audit_chain,
};
use sqlx::PgPool;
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

/// Builds the exchange API router protected by Ed25519 request signatures and scoped keys (`H-007`).
pub fn build_authenticated_router(state: AppState, auth_guard: ApiAuthGuard) -> Router {
    let read_routes = Router::new()
        .route("/v1/ledger/invariants", get(ledger_invariants))
        .route_layer(middleware::from_fn_with_state(
            (auth_guard.clone(), ApiScope::Read),
            require_scope_middleware,
        ));

    let trade_routes = Router::new()
        .route("/v1/accounts", post(create_account))
        .route("/v1/deposits", post(deposit))
        .route("/v1/transfers", post(transfer))
        .route_layer(middleware::from_fn_with_state(
            (auth_guard.clone(), ApiScope::Trade),
            require_scope_middleware,
        ));

    let withdraw_routes = Router::new()
        .route("/v1/withdrawals", post(request_withdrawal))
        .route("/v1/withdrawals/{intent_id}/approve", post(approve_withdrawal))
        .route_layer(middleware::from_fn_with_state(
            (auth_guard, ApiScope::Withdraw),
            require_scope_middleware,
        ));

    Router::new()
        .route("/health", get(health).options(testnet_preflight))
        .route(
            "/v1/testnet/status",
            get(binance::status).options(testnet_preflight),
        )
        .route(
            "/v1/testnet/market",
            get(binance::market).options(testnet_preflight),
        )
        .route(
            "/v1/testnet/account",
            get(binance::account).options(testnet_preflight),
        )
        .route(
            "/v1/testnet/orders",
            post(binance::place_order).options(testnet_preflight),
        )
        .route(
            "/v1/ledger/invariants",
            axum::routing::options(testnet_preflight),
        )
        .route("/v1/accounts", axum::routing::options(testnet_preflight))
        .route("/v1/deposits", axum::routing::options(testnet_preflight))
        .route("/v1/transfers", axum::routing::options(testnet_preflight))
        .route(
            "/v1/withdrawals",
            axum::routing::options(testnet_preflight),
        )
        .route(
            "/v1/withdrawals/{intent_id}/approve",
            axum::routing::options(testnet_preflight),
        )
        .merge(read_routes)
        .merge(trade_routes)
        .merge(withdraw_routes)
        .layer(middleware::from_fn(local_web_cors))
        .with_state(state)
}

const LOCAL_WEB_ORIGINS: [&str; 2] = ["http://localhost:4173", "http://127.0.0.1:4173"];
const ALLOWED_CORS_HEADERS: &str =
    "content-type, x-gcex-key-id, x-gcex-timestamp-ms, x-gcex-nonce, x-gcex-signature";

async fn testnet_preflight() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn local_web_cors(request: Request, next: middleware::Next) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .filter(|origin| LOCAL_WEB_ORIGINS.contains(origin))
        .map(str::to_owned);
    let is_preflight = request.method() == Method::OPTIONS;
    let mut response = if is_preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(request).await
    };

    response
        .headers_mut()
        .append(header::VARY, HeaderValue::from_static("Origin"));

    if let Some(origin) = origin {
        if let Ok(value) = HeaderValue::from_str(&origin) {
            response
                .headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, value);
        }
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(ALLOWED_CORS_HEADERS),
        );
    }
    response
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
    pub amount_atomic: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TransferReq {
    pub idempotency_key: String,
    pub correlation_id: String,
    pub from_account: String,
    pub to_account: String,
    pub amount_atomic: i64,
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
                amount_atomic: -i128::from(req.amount_atomic),
            },
            Posting {
                account_id: req.account_id,
                amount_atomic: i128::from(req.amount_atomic),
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
                amount_atomic: -i128::from(req.amount_atomic),
            },
            Posting {
                account_id: req.to_account,
                amount_atomic: i128::from(req.amount_atomic),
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
                amount_atomic: -i128::from(req.intent.amount_atomic),
            },
            Posting {
                account_id: escrow,
                amount_atomic: i128::from(req.intent.amount_atomic),
            },
        ],
    ) {
        Ok(entry) => {
            {
                let mut policy = state.policy.lock().expect("policy mutex poisoned");
                if let Err(e) =
                    policy.bind_escrow_entry(&req.intent.intent_id, entry.entry_id.to_string())
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    );
                }
            }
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
        Err(e) => {
            let rolled_back = {
                let mut policy = state.policy.lock().expect("policy mutex poisoned");
                policy.rollback_unfunded_intent(&req.intent.intent_id)
            };
            state.audit.append(
                &req.correlation_id,
                "WITHDRAWAL_ESCROW_FAILED_ROLLED_BACK",
                serde_json::json!({
                    "intent_id": req.intent.intent_id,
                    "rolled_back": rolled_back,
                    "reason": e.to_string()
                })
                .to_string(),
            );
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
        }
    }
}

async fn approve_withdrawal(
    State(state): State<AppState>,
    Path(intent_id): Path<String>,
    Json(req): Json<ApproveReq>,
) -> impl IntoResponse {
    let mut policy = state.policy.lock().expect("policy mutex poisoned");
    let has_escrow = policy
        .get_record(&intent_id)
        .is_some_and(|r| r.escrow_entry_id.is_some());
    if !has_escrow {
        let reason = format!("intent '{intent_id}' is unknown or lacks ledger escrow backing");
        state.audit.append(
            &req.correlation_id,
            "WITHDRAWAL_APPROVAL_REJECTED",
            serde_json::json!({ "intent_id": intent_id, "approver": req.approver, "reason": reason })
                .to_string(),
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": reason })),
        );
    }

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

#[derive(Clone)]
pub struct DurableAppState {
    pub ledger: Arc<PostgresLedger>,
    pub outbox: Arc<PostgresAuditOutbox>,
    pub redis_audit: Arc<RedisAuditBus>,
    pub policy_config: PolicyConfig,
    pub policy: Arc<Mutex<SigningPolicyEngine>>,
    pub frost: Arc<Mutex<FrostCustodyCluster>>,
}

impl DurableAppState {
    pub async fn new(
        database_url: &str,
        redis_url: &str,
        redis_stream_key: &str,
        policy_config: PolicyConfig,
        frost_seed: u64,
    ) -> Result<Self, String> {
        let pool = PgPool::connect(database_url)
            .await
            .map_err(|e| format!("PostgreSQL connect failed: {e}"))?;
        let ledger = Arc::new(PostgresLedger::new(pool.clone()));
        ledger
            .run_migrations()
            .await
            .map_err(|e| format!("PostgreSQL migrations failed: {e}"))?;

        ledger
            .ensure_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
            .await
            .map_err(|e| format!("seed omnibus account failed: {e}"))?;
        ledger
            .ensure_account("escrow_withdraw_SYN_BTC", "SYN_BTC", AccountKind::Escrow)
            .await
            .map_err(|e| format!("seed escrow account failed: {e}"))?;

        let redis_audit = Arc::new(
            RedisAuditBus::new(redis_url, redis_stream_key)
                .map_err(|e| format!("Redis audit setup failed: {e}"))?,
        );
        redis_audit
            .recover_from_stream()
            .await
            .map_err(|e| format!("Redis audit recovery failed: {e}"))?;

        let cluster = FrostCustodyCluster::new_dkg(2, 3, frost_seed)
            .map_err(|e| format!("FROST setup failed: {e}"))?;

        Ok(Self {
            ledger,
            outbox: Arc::new(PostgresAuditOutbox::new(pool)),
            redis_audit,
            policy_config: policy_config.clone(),
            policy: Arc::new(Mutex::new(SigningPolicyEngine::new(policy_config))),
            frost: Arc::new(Mutex::new(cluster)),
        })
    }
}

/// Builds the durable exchange API router protected by Ed25519 request signatures and scoped keys (`H-007`).
pub fn build_durable_authenticated_router(
    state: DurableAppState,
    auth_guard: ApiAuthGuard,
) -> Router {
    let read_routes = Router::new()
        .route("/v1/ledger/invariants", get(durable_ledger_invariants))
        .route_layer(middleware::from_fn_with_state(
            (auth_guard.clone(), ApiScope::Read),
            require_scope_middleware,
        ));

    let trade_routes = Router::new()
        .route("/v1/accounts", post(durable_create_account))
        .route("/v1/deposits", post(durable_deposit))
        .route("/v1/transfers", post(durable_transfer))
        .route("/v1/audit/relay", post(durable_relay_audit))
        .route_layer(middleware::from_fn_with_state(
            (auth_guard.clone(), ApiScope::Trade),
            require_scope_middleware,
        ));

    let withdraw_routes = Router::new()
        .route("/v1/withdrawals", post(durable_request_withdrawal))
        .route(
            "/v1/withdrawals/{intent_id}/approve",
            post(durable_approve_withdrawal),
        )
        .route_layer(middleware::from_fn_with_state(
            (auth_guard, ApiScope::Withdraw),
            require_scope_middleware,
        ));

    Router::new()
        .route("/health", get(durable_health).options(testnet_preflight))
        .route("/v1/testnet/status", get(binance::status).options(testnet_preflight))
        .route("/v1/testnet/market", get(binance::market).options(testnet_preflight))
        .route("/v1/testnet/account", get(binance::account).options(testnet_preflight))
        .route("/v1/testnet/orders", post(binance::place_order).options(testnet_preflight))
        .route("/v1/ledger/invariants", axum::routing::options(testnet_preflight))
        .route("/v1/accounts", axum::routing::options(testnet_preflight))
        .route("/v1/deposits", axum::routing::options(testnet_preflight))
        .route("/v1/transfers", axum::routing::options(testnet_preflight))
        .route("/v1/withdrawals", axum::routing::options(testnet_preflight))
        .route(
            "/v1/withdrawals/{intent_id}/approve",
            axum::routing::options(testnet_preflight),
        )
        .route("/v1/audit/relay", axum::routing::options(testnet_preflight))
        .merge(read_routes)
        .merge(trade_routes)
        .merge(withdraw_routes)
        .layer(middleware::from_fn(local_web_cors))
        .with_state(state)
}

async fn durable_health() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({ "status": "ok", "mode": "durable-postgres-redis" })),
    )
}

async fn durable_create_account(
    State(state): State<DurableAppState>,
    Json(req): Json<CreateAccountReq>,
) -> impl IntoResponse {
    match state
        .ledger
        .create_account_with_audit(
            &req.account_id,
            &req.asset,
            AccountKind::UserLiability,
            &req.account_id,
        )
        .await
    {
        Ok(account) => (StatusCode::CREATED, Json(serde_json::json!(account))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
}

async fn durable_deposit(
    State(state): State<DurableAppState>,
    Json(req): Json<DepositReq>,
) -> impl IntoResponse {
    if req.amount_atomic <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "deposit amount must be positive" })),
        );
    }
    let omnibus = format!("sys_omnibus_{}", req.asset);
    match state
        .ledger
        .post_entry_with_audit(
            &req.idempotency_key,
            &req.correlation_id,
            "durable synthetic deposit",
            vec![
                Posting {
                    account_id: omnibus,
                    amount_atomic: -i128::from(req.amount_atomic),
                },
                Posting {
                    account_id: req.account_id,
                    amount_atomic: i128::from(req.amount_atomic),
                },
            ],
            "DEPOSIT_POSTED",
        )
        .await
    {
        Ok(entry) => (StatusCode::OK, Json(serde_json::json!(entry))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
}

async fn durable_transfer(
    State(state): State<DurableAppState>,
    Json(req): Json<TransferReq>,
) -> impl IntoResponse {
    if req.amount_atomic <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "transfer amount must be positive" })),
        );
    }
    match state
        .ledger
        .post_entry_with_audit(
            &req.idempotency_key,
            &req.correlation_id,
            "durable synthetic internal transfer",
            vec![
                Posting {
                    account_id: req.from_account,
                    amount_atomic: -i128::from(req.amount_atomic),
                },
                Posting {
                    account_id: req.to_account,
                    amount_atomic: i128::from(req.amount_atomic),
                },
            ],
            "TRANSFER_POSTED",
        )
        .await
    {
        Ok(entry) => (StatusCode::OK, Json(serde_json::json!(entry))),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
}

async fn durable_request_withdrawal(
    State(state): State<DurableAppState>,
    Json(req): Json<WithdrawalReq>,
) -> impl IntoResponse {
    if req.intent.amount_atomic <= 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "withdrawal amount must be positive" })),
        );
    }

    if !state
        .policy_config
        .allowed_destinations
        .contains(&req.intent.destination)
    {
        let reason = format!(
            "destination '{}' is not on the synthetic allowlist",
            req.intent.destination
        );
        let payload = serde_json::json!({
            "intent_id": req.intent.intent_id,
            "reason": reason,
        })
        .to_string();
        if let Err(err) = state
            .ledger
            .append_audit_outbox(&req.correlation_id, "WITHDRAWAL_POLICY_REJECTED", &payload)
            .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            );
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": reason })),
        );
    }

    let intent_digest_hex = req.intent.digest_hex();
    let withdraw_req = DurableWithdrawalRequest {
        intent_id: &req.intent.intent_id,
        account_id: &req.intent.account_id,
        asset: &req.intent.asset,
        amount_atomic: req.intent.amount_atomic,
        destination: &req.intent.destination,
        nonce: req.intent.nonce,
        intent_digest_hex: &intent_digest_hex,
        idempotency_key: &req.idempotency_key,
        correlation_id: &req.correlation_id,
        velocity_cap_atomic: state.policy_config.velocity_cap_atomic,
        velocity_window_secs: state.policy_config.velocity_window_secs,
    };

    match state.ledger.submit_durable_withdrawal(&withdraw_req).await {
        Ok(entry) => (
            StatusCode::CREATED,
            Json(serde_json::json!({
                "intent_id": req.intent.intent_id,
                "intent_digest_hex": intent_digest_hex,
                "status": IntentStatus::Pending,
                "ledger_entry_id": entry.entry_id,
            })),
        ),
        Err(err) => {
            let status = match &err {
                LedgerError::IdempotencyConflict(_) => StatusCode::CONFLICT,
                LedgerError::InsufficientBalance { account_id, .. }
                    if account_id == "velocity_window" =>
                {
                    StatusCode::FORBIDDEN
                }
                LedgerError::AccountNotFound(_)
                | LedgerError::InvalidPostings
                | LedgerError::Overflow
                | LedgerError::MixedAssets
                | LedgerError::UnbalancedEntry(_)
                | LedgerError::InsufficientBalance { .. } => StatusCode::BAD_REQUEST,
                LedgerError::AccountExists(_)
                | LedgerError::Database(_)
                | LedgerError::Audit(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (status, Json(serde_json::json!({ "error": err.to_string() })))
        }
    }
}

async fn durable_approve_withdrawal(
    State(state): State<DurableAppState>,
    Path(intent_id): Path<String>,
    Json(req): Json<ApproveReq>,
) -> impl IntoResponse {
    if !state
        .policy_config
        .authorized_approvers
        .contains(&req.approver)
    {
        let reason = format!("approver '{}' is not authorized", req.approver);
        let payload = serde_json::json!({
            "intent_id": intent_id,
            "approver": req.approver,
            "reason": reason,
        })
        .to_string();
        if let Err(err) = state
            .ledger
            .append_audit_outbox(&req.correlation_id, "WITHDRAWAL_APPROVAL_REJECTED", &payload)
            .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            );
        }
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": reason })),
        );
    }

    let approval = match state
        .ledger
        .approve_durable_withdrawal(
            &intent_id,
            &req.approver,
            state.policy_config.min_approvals,
            &req.correlation_id,
        )
        .await
    {
        Ok(approval) => approval,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": err.to_string() })),
            );
        }
    };

    match approval.status.as_str() {
        "Pending" => (
            StatusCode::OK,
            Json(serde_json::json!(ApproveResp {
                intent_id,
                status: IntentStatus::Pending,
                receipt: None,
            })),
        ),
        "Approved" => {
            let digest_bytes = match hex::decode(&approval.intent_digest_hex) {
                Ok(bytes) => bytes,
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({
                            "error": format!("invalid persisted intent digest hex: {err}")
                        })),
                    );
                }
            };
            let digest: [u8; 32] = match digest_bytes.try_into() {
                Ok(arr) => arr,
                Err(_) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({
                            "error": "persisted intent digest is not 32 bytes"
                        })),
                    );
                }
            };

            let (group_public_key_hex, signature_hex) = {
                let mut cluster = state.frost.lock().expect("frost mutex poisoned");
                let session_id = SessionId(format!("intent-{intent_id}"));
                let sig_bytes = match cluster.sign_message(&session_id, &digest) {
                    Ok(sig) => sig,
                    Err(err) => {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": err.to_string() })),
                        );
                    }
                };
                if let Err(err) = cluster.verify_signature(&digest, &sig_bytes) {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": err.to_string() })),
                    );
                }
                let group_pk = match cluster.group_public_key_hex() {
                    Ok(pk) => pk,
                    Err(err) => {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": err.to_string() })),
                        );
                    }
                };
                (group_pk, hex::encode(&sig_bytes))
            };

            let receipt = SignedWithdrawalReceipt {
                intent_id: intent_id.clone(),
                intent_digest_hex: approval.intent_digest_hex,
                group_public_key_hex,
                signature_hex,
                approvers: approval.approvers,
                signed_at: Utc::now(),
            };
            let receipt_json = match serde_json::to_string(&receipt) {
                Ok(json) => json,
                Err(err) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": err.to_string() })),
                    );
                }
            };

            if let Err(err) = state
                .ledger
                .sign_durable_withdrawal(
                    &intent_id,
                    &receipt.signature_hex,
                    &receipt_json,
                    &req.correlation_id,
                )
                .await
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": err.to_string() })),
                );
            }

            (
                StatusCode::OK,
                Json(serde_json::json!(ApproveResp {
                    intent_id,
                    status: IntentStatus::Signed,
                    receipt: Some(receipt),
                })),
            )
        }
        other => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": format!("unexpected approval status '{other}'")
            })),
        ),
    }
}

async fn durable_relay_audit(
    State(state): State<DurableAppState>,
) -> impl IntoResponse {
    match state.outbox.deliver_one(&state.redis_audit).await {
        Ok(delivered) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "delivered": delivered,
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
}

async fn durable_ledger_invariants(
    State(state): State<DurableAppState>,
) -> impl IntoResponse {
    match state.ledger.verify_invariants().await {
        Ok(ledger_report) => {
            let events = state.redis_audit.snapshot().await.unwrap_or_default();
            let pending = state.outbox.pending_count().await.unwrap_or(-1);
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ledger": ledger_report,
                    "audit_chain_valid": verify_audit_chain(&events),
                    "audit_event_count": events.len(),
                    "audit_outbox_pending": pending,
                })),
            )
        }
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        ),
    }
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
    async fn testnet_status_is_redacted_and_local_web_origin_gets_cors() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let app = build_authenticated_router(state, ApiAuthGuard::new(vec![]));

        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/testnet/status")
                    .header("origin", "http://localhost:4173")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
            Some("http://localhost:4173")
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status["provider"], "Binance");
        assert_eq!(status["environment"], "Spot Testnet");
        assert!(status.get("api_key").is_none());
        assert!(status.get("api_secret").is_none());

        let preflight = app
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/v1/testnet/orders")
                    .header("origin", "http://localhost:4173")
                    .header("access-control-request-method", "POST")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(preflight.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            preflight
                .headers()
                .get("access-control-allow-methods")
                .and_then(|value| value.to_str().ok()),
            Some("GET, POST, OPTIONS")
        );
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

    fn make_signing_key(byte_seed: u8) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[byte_seed; 32])
    }

    fn make_guard_and_keys() -> (
        ApiAuthGuard,
        ed25519_dalek::SigningKey,
        ed25519_dalek::SigningKey,
        ed25519_dalek::SigningKey,
    ) {
        let read_sk = make_signing_key(1);
        let trade_sk = make_signing_key(2);
        let withdraw_sk = make_signing_key(3);

        let guard = ApiAuthGuard::new(vec![
            auth::ApiKeyEntry {
                key_id: "key-read".to_string(),
                verifying_key: read_sk.verifying_key(),
                scopes: BTreeSet::from([ApiScope::Read]),
            },
            auth::ApiKeyEntry {
                key_id: "key-trade".to_string(),
                verifying_key: trade_sk.verifying_key(),
                scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade]),
            },
            auth::ApiKeyEntry {
                key_id: "key-admin".to_string(),
                verifying_key: withdraw_sk.verifying_key(),
                scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade, ApiScope::Withdraw]),
            },
        ]);

        (guard, read_sk, trade_sk, withdraw_sk)
    }

    fn signed_request(
        method: &str,
        uri: &str,
        body_bytes: Vec<u8>,
        key_id: &str,
        signing_key: &ed25519_dalek::SigningKey,
        timestamp_ms: i64,
        nonce: &str,
    ) -> Request<Body> {
        let parsed_uri: axum::http::Uri = uri.parse().unwrap();
        let sig_hex = auth::sign_canonical_request(
            signing_key,
            key_id,
            method,
            parsed_uri.path(),
            parsed_uri.query(),
            &body_bytes,
            timestamp_ms,
            nonce,
        );
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header(auth::HEADER_KEY_ID, key_id)
            .header(auth::HEADER_TIMESTAMP_MS, timestamp_ms.to_string())
            .header(auth::HEADER_NONCE, nonce)
            .header(auth::HEADER_SIGNATURE, sig_hex)
            .body(Body::from(body_bytes))
            .unwrap()
    }

    #[tokio::test]
    async fn authenticated_router_valid_requests_and_public_health_succeed() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, read_sk, trade_sk, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);

        // /health is public without auth headers.
        let health_resp = app
            .clone()
            .oneshot(Request::builder().uri("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        // Valid Trade-scoped signed request creates account (201 CREATED).
        let now_ms = Utc::now().timestamp_millis();
        let body = serde_json::json!({ "account_id": "auth_user_1", "asset": "SYN_BTC" })
            .to_string()
            .into_bytes();
        let req = signed_request(
            "POST",
            "/v1/accounts",
            body,
            "key-trade",
            &trade_sk,
            now_ms,
            "nonce-acct-1",
        );
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        // Valid Read-scoped signed request with reordered query params succeeds (200 OK).
        // Client signs canonical sorted query (`a=1&b=2`), sends `?b=2&a=1`.
        let sig_hex = auth::sign_canonical_request(
            &read_sk,
            "key-read",
            "GET",
            "/v1/ledger/invariants",
            Some("a=1&b=2"),
            b"",
            now_ms,
            "nonce-read-1",
        );
        let req = Request::builder()
            .method("GET")
            .uri("/v1/ledger/invariants?b=2&a=1")
            .header(auth::HEADER_KEY_ID, "key-read")
            .header(auth::HEADER_TIMESTAMP_MS, now_ms.to_string())
            .header(auth::HEADER_NONCE, "nonce-read-1")
            .header(auth::HEADER_SIGNATURE, sig_hex)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn authenticated_router_rejects_cross_endpoint_and_cross_method_replay() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, _, _, admin_sk) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);

        let now_ms = Utc::now().timestamp_millis();
        let body = serde_json::json!({ "account_id": "u1", "asset": "SYN_BTC" })
            .to_string()
            .into_bytes();

        // Sign for POST /v1/accounts, replay on POST /v1/deposits -> 401 UNAUTHORIZED.
        let sig_for_accounts = auth::sign_canonical_request(
            &admin_sk,
            "key-admin",
            "POST",
            "/v1/accounts",
            None,
            &body,
            now_ms,
            "nonce-cross-ep",
        );
        let req_wrong_path = Request::builder()
            .method("POST")
            .uri("/v1/deposits")
            .header("content-type", "application/json")
            .header(auth::HEADER_KEY_ID, "key-admin")
            .header(auth::HEADER_TIMESTAMP_MS, now_ms.to_string())
            .header(auth::HEADER_NONCE, "nonce-cross-ep")
            .header(auth::HEADER_SIGNATURE, sig_for_accounts)
            .body(Body::from(body))
            .unwrap();
        let resp = app.clone().oneshot(req_wrong_path).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Sign for GET /v1/ledger/invariants, replay as POST /v1/ledger/invariants (or another method) -> 401.
        let sig_for_get = auth::sign_canonical_request(
            &admin_sk,
            "key-admin",
            "GET",
            "/v1/accounts",
            None,
            b"",
            now_ms,
            "nonce-cross-method",
        );
        let req_wrong_method = Request::builder()
            .method("POST")
            .uri("/v1/accounts")
            .header("content-type", "application/json")
            .header(auth::HEADER_KEY_ID, "key-admin")
            .header(auth::HEADER_TIMESTAMP_MS, now_ms.to_string())
            .header(auth::HEADER_NONCE, "nonce-cross-method")
            .header(auth::HEADER_SIGNATURE, sig_for_get)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_wrong_method).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_router_rejects_tampered_query_or_body() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, read_sk, trade_sk, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);
        let now_ms = Utc::now().timestamp_millis();

        // Tampered body -> 401 UNAUTHORIZED.
        let signed_body = serde_json::json!({ "account_id": "u1", "asset": "SYN_BTC" })
            .to_string()
            .into_bytes();
        let tampered_body = serde_json::json!({ "account_id": "u2", "asset": "SYN_BTC" })
            .to_string()
            .into_bytes();
        let sig_body = auth::sign_canonical_request(
            &trade_sk,
            "key-trade",
            "POST",
            "/v1/accounts",
            None,
            &signed_body,
            now_ms,
            "nonce-tamper-body",
        );
        let req_body = Request::builder()
            .method("POST")
            .uri("/v1/accounts")
            .header("content-type", "application/json")
            .header(auth::HEADER_KEY_ID, "key-trade")
            .header(auth::HEADER_TIMESTAMP_MS, now_ms.to_string())
            .header(auth::HEADER_NONCE, "nonce-tamper-body")
            .header(auth::HEADER_SIGNATURE, sig_body)
            .body(Body::from(tampered_body))
            .unwrap();
        let resp = app.clone().oneshot(req_body).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // Tampered query -> 401 UNAUTHORIZED.
        let sig_query = auth::sign_canonical_request(
            &read_sk,
            "key-read",
            "GET",
            "/v1/ledger/invariants",
            Some("limit=10"),
            b"",
            now_ms,
            "nonce-tamper-query",
        );
        let req_query = Request::builder()
            .method("GET")
            .uri("/v1/ledger/invariants?limit=999")
            .header(auth::HEADER_KEY_ID, "key-read")
            .header(auth::HEADER_TIMESTAMP_MS, now_ms.to_string())
            .header(auth::HEADER_NONCE, "nonce-tamper-query")
            .header(auth::HEADER_SIGNATURE, sig_query)
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_query).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_router_rejects_expired_or_skewed_timestamp() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, read_sk, _, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);
        let now_ms = Utc::now().timestamp_millis();

        for bad_ts in [now_ms - 31_000, now_ms + 31_000] {
            let req = signed_request(
                "GET",
                "/v1/ledger/invariants",
                Vec::new(),
                "key-read",
                &read_sk,
                bad_ts,
                &format!("nonce-skew-{bad_ts}"),
            );
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[tokio::test]
    async fn authenticated_router_rejects_duplicate_key_id_nonce_replay() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, read_sk, _, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);
        let now_ms = Utc::now().timestamp_millis();

        let req1 = signed_request(
            "GET",
            "/v1/ledger/invariants",
            Vec::new(),
            "key-read",
            &read_sk,
            now_ms,
            "nonce-replay-01",
        );
        let resp1 = app.clone().oneshot(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Exact same (key_id, nonce) sent a second time -> 401 UNAUTHORIZED.
        let req2 = signed_request(
            "GET",
            "/v1/ledger/invariants",
            Vec::new(),
            "key-read",
            &read_sk,
            now_ms,
            "nonce-replay-01",
        );
        let resp2 = app.oneshot(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn authenticated_router_rejects_insufficient_scope_with_403() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, read_sk, trade_sk, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);
        let now_ms = Utc::now().timestamp_millis();

        // Trade-only key calling /v1/withdrawals -> 403 FORBIDDEN.
        let wd_body = serde_json::json!({
            "idempotency_key": "wd-lock-1",
            "correlation_id": "corr-wd-1",
            "intent": WithdrawalIntent {
                intent_id: "wd-001".to_string(),
                account_id: "user_01".to_string(),
                asset: "SYN_BTC".to_string(),
                amount_atomic: 1000,
                destination: "syn_cold_vault_01".to_string(),
                nonce: 1,
            }
        })
        .to_string()
        .into_bytes();
        let req_wd = signed_request(
            "POST",
            "/v1/withdrawals",
            wd_body,
            "key-trade",
            &trade_sk,
            now_ms,
            "nonce-scope-wd",
        );
        let resp_wd = app.clone().oneshot(req_wd).await.unwrap();
        assert_eq!(resp_wd.status(), StatusCode::FORBIDDEN);

        // Read-only key calling /v1/accounts -> 403 FORBIDDEN.
        let acct_body = serde_json::json!({ "account_id": "u1", "asset": "SYN_BTC" })
            .to_string()
            .into_bytes();
        let req_acct = signed_request(
            "POST",
            "/v1/accounts",
            acct_body,
            "key-read",
            &read_sk,
            now_ms,
            "nonce-scope-acct",
        );
        let resp_acct = app.oneshot(req_acct).await.unwrap();
        assert_eq!(resp_acct.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn cors_preflight_allows_loopback_auth_headers_and_omits_non_loopback_origin() {
        let state = AppState::new_synthetic(default_policy(), 20261214);
        let (guard, _, _, _) = make_guard_and_keys();
        let app = build_authenticated_router(state, guard);

        for (uri, method) in [
            ("/health", "GET"),
            ("/v1/ledger/invariants", "GET"),
            ("/v1/accounts", "POST"),
            ("/v1/deposits", "POST"),
            ("/v1/transfers", "POST"),
            ("/v1/withdrawals", "POST"),
            ("/v1/withdrawals/wd-1/approve", "POST"),
            ("/v1/audit/relay", "POST"),
        ] {
            let allowed = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri(uri)
                        .header("origin", "http://127.0.0.1:4173")
                        .header("access-control-request-method", method)
                        .header(
                            "access-control-request-headers",
                            "content-type, x-gcex-key-id, x-gcex-timestamp-ms, x-gcex-nonce, x-gcex-signature",
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(allowed.status(), StatusCode::NO_CONTENT, "uri={uri}");
            assert_eq!(
                allowed
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("http://127.0.0.1:4173"),
                "uri={uri}"
            );
            assert_eq!(
                allowed
                    .headers()
                    .get("access-control-allow-methods")
                    .and_then(|v| v.to_str().ok()),
                Some("GET, POST, OPTIONS"),
                "uri={uri}"
            );
            let allow_headers = allowed
                .headers()
                .get("access-control-allow-headers")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_ascii_lowercase();
            for expected in [
                "content-type",
                "x-gcex-key-id",
                "x-gcex-timestamp-ms",
                "x-gcex-nonce",
                "x-gcex-signature",
            ] {
                assert!(
                    allow_headers.contains(expected),
                    "uri={uri} missing {expected} in {allow_headers}"
                );
            }

            let rejected = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("OPTIONS")
                        .uri(uri)
                        .header("origin", "https://evil.example")
                        .header("access-control-request-method", method)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                rejected
                    .headers()
                    .get("access-control-allow-origin")
                    .is_none(),
                "uri={uri} must omit allow-origin for non-loopback origin"
            );
        }

        // Auth enforcement remains active on GET/POST even with an allowed loopback Origin.
        for (uri, method) in [("/v1/ledger/invariants", "GET"), ("/v1/withdrawals", "POST")] {
            let unauth = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("origin", "http://127.0.0.1:4173")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED, "uri={uri}");
            assert_eq!(
                unauth
                    .headers()
                    .get("access-control-allow-origin")
                    .and_then(|v| v.to_str().ok()),
                Some("http://127.0.0.1:4173"),
                "uri={uri}"
            );
        }
    }

    #[tokio::test]
    async fn failed_withdrawal_escrow_rolls_back_policy_and_allows_retry_after_funding() {
        let mut policy_cfg = default_policy();
        policy_cfg.velocity_cap_atomic = 600_000;
        let state = AppState::new_synthetic(policy_cfg, 20261214);
        let app = build_router(state.clone());

        // Create account with 0 balance.
        let (st, _) = post_json(
            &app,
            "/v1/accounts",
            serde_json::json!({ "account_id": "user_retry", "asset": "SYN_BTC" }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);

        // Request withdrawal of 500_000 (within 600_000 cap) while unfunded -> 400 BAD_REQUEST.
        let intent = WithdrawalIntent {
            intent_id: "wd-retry-1".to_string(),
            account_id: "user_retry".to_string(),
            asset: "SYN_BTC".to_string(),
            amount_atomic: 500_000,
            destination: "syn_cold_vault_01".to_string(),
            nonce: 42,
        };
        let (st, err_json) = post_json(
            &app,
            "/v1/withdrawals",
            serde_json::json!({
                "idempotency_key": "wd-lock-unfunded",
                "correlation_id": "corr-wd-unfunded",
                "intent": intent
            }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            err_json["error"]
                .as_str()
                .unwrap_or_default()
                .contains("insufficient balance")
        );

        // Policy record must have been rolled back and approval must be rejected.
        assert!(
            state
                .policy
                .lock()
                .unwrap()
                .get_record("wd-retry-1")
                .is_none()
        );
        let (st, _) = post_json(
            &app,
            "/v1/withdrawals/wd-retry-1/approve",
            serde_json::json!({ "correlation_id": "corr-wd-unfunded-app", "approver": "ops_alice" }),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(
            state
                .audit
                .snapshot()
                .iter()
                .any(|ev| ev.event_type == "WITHDRAWAL_ESCROW_FAILED_ROLLED_BACK")
        );

        // Fund the account, then retry the exact same (account_id, nonce) and 500_000 amount.
        // If velocity cap had been burned, 500_000 + 500_000 > 600_000 would have failed!
        let (st, _) = post_json(
            &app,
            "/v1/deposits",
            serde_json::json!({
                "idempotency_key": "dep-retry-1",
                "correlation_id": "corr-dep-retry-1",
                "account_id": "user_retry",
                "asset": "SYN_BTC",
                "amount_atomic": 500_000
            }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, _) = post_json(
            &app,
            "/v1/withdrawals",
            serde_json::json!({
                "idempotency_key": "wd-lock-funded",
                "correlation_id": "corr-wd-funded",
                "intent": intent
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert!(
            state
                .policy
                .lock()
                .unwrap()
                .get_record("wd-retry-1")
                .unwrap()
                .escrow_entry_id
                .is_some()
        );

        // Quorum approval & FROST signing succeed cleanly.
        let (st, _) = post_json(
            &app,
            "/v1/withdrawals/wd-retry-1/approve",
            serde_json::json!({ "correlation_id": "corr-wd-funded", "approver": "ops_alice" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let (st, a2) = post_json(
            &app,
            "/v1/withdrawals/wd-retry-1/approve",
            serde_json::json!({ "correlation_id": "corr-wd-funded", "approver": "sec_bob" }),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(a2["status"], "Signed");
        assert!(state.ledger.verify_invariants().is_green());
        assert!(state.audit.verify_chain());
    }
}
