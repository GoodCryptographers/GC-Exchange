//! Live Docker Compose PostgreSQL single-transaction matching settlement tests.
//!
//! Marked `#[ignore]` so offline `cargo test --offline` runs without Docker.

use std::sync::OnceLock;

use ledger::{
    AccountKind, DurableFillSettlement, LedgerError, PostgresLedger, Posting,
};
use matching_engine::{
    BASE_ASSET, MatchingError, Order, OrderBook, QUOTE_ASSET, SYS_FEE_QUOTE_ACCOUNT,
    SYS_OMNIBUS_BASE_ACCOUNT, SYS_OMNIBUS_QUOTE_ACCOUNT, Side, base_account_id, quote_account_id,
    settle_fills_postgres,
};
use sqlx::{PgPool, Row};
use tokio::sync::Mutex;
use uuid::Uuid;

fn live_test_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab".into()
    })
}

async fn setup_trader_accounts(
    ledger: &PostgresLedger,
    trader: &str,
    base_balance: i64,
    quote_balance: i64,
    suffix: &str,
) {
    let base_id = base_account_id(trader);
    let quote_id = quote_account_id(trader);
    ledger
        .ensure_account(&base_id, BASE_ASSET, AccountKind::UserLiability)
        .await
        .expect("create trader base account");
    ledger
        .ensure_account(&quote_id, QUOTE_ASSET, AccountKind::UserLiability)
        .await
        .expect("create trader quote account");

    if base_balance > 0 {
        ledger
            .post_entry(
                &format!("seed-base-{trader}-{suffix}"),
                &format!("corr-seed-{trader}-{suffix}"),
                "seed trader base",
                vec![
                    Posting {
                        account_id: SYS_OMNIBUS_BASE_ACCOUNT.to_string(),
                        amount_atomic: -i128::from(base_balance),
                    },
                    Posting {
                        account_id: base_id,
                        amount_atomic: i128::from(base_balance),
                    },
                ],
            )
            .await
            .expect("seed base balance");
    }

    if quote_balance > 0 {
        ledger
            .post_entry(
                &format!("seed-quote-{trader}-{suffix}"),
                &format!("corr-seed-{trader}-{suffix}"),
                "seed trader quote",
                vec![
                    Posting {
                        account_id: SYS_OMNIBUS_QUOTE_ACCOUNT.to_string(),
                        amount_atomic: -i128::from(quote_balance),
                    },
                    Posting {
                        account_id: quote_id,
                        amount_atomic: i128::from(quote_balance),
                    },
                ],
            )
            .await
            .expect("seed quote balance");
    }
}

async fn get_balance(pool: &PgPool, account_id: &str) -> i64 {
    sqlx::query("SELECT balance_atomic FROM accounts WHERE account_id = $1")
        .bind(account_id)
        .fetch_one(pool)
        .await
        .expect("fetch balance")
        .get("balance_atomic")
}

#[tokio::test]
#[ignore = "requires live Docker Compose PostgreSQL and Redis"]
async fn postgres_atomic_match_settlement_idempotency_conflict_and_rollback() {
    let _guard = live_test_lock().lock().await;
    let pool = PgPool::connect(&database_url()).await.expect("connect pg");
    let ledger = PostgresLedger::new(pool.clone());
    ledger.run_migrations().await.expect("run migrations");

    ledger
        .ensure_account(SYS_OMNIBUS_BASE_ACCOUNT, BASE_ASSET, AccountKind::SystemOmnibus)
        .await
        .expect("ensure sys_omnibus_BASE");
    ledger
        .ensure_account(SYS_OMNIBUS_QUOTE_ACCOUNT, QUOTE_ASSET, AccountKind::SystemOmnibus)
        .await
        .expect("ensure sys_omnibus_QUOTE");
    ledger
        .ensure_account(SYS_FEE_QUOTE_ACCOUNT, QUOTE_ASSET, AccountKind::UserLiability)
        .await
        .expect("ensure sys_fee_QUOTE");

    let suffix = Uuid::new_v4().simple().to_string();
    let maker = format!("pg_maker_{suffix}");
    let taker = format!("pg_taker_{suffix}");
    let underfunded = format!("pg_underfunded_{suffix}");

    setup_trader_accounts(&ledger, &maker, 100, 0, &suffix).await;
    setup_trader_accounts(&ledger, &taker, 0, 50_000, &suffix).await;
    setup_trader_accounts(&ledger, &underfunded, 0, 5_000, &suffix).await;

    let fee_before = get_balance(&pool, SYS_FEE_QUOTE_ACCOUNT).await;

    // 1. Execute match at 17 bps fee: 10 base @ 1_000 quote = 10_000 quote; fee = (10_000 * 17) / 10_000 = 17.
    let mut book = OrderBook::new();
    book.submit_order(
        Order {
            order_id: format!("ask-{suffix}"),
            account_id: maker.clone(),
            side: Side::Ask,
            price_ticks: 1_000,
            qty_atomic: 10,
            seq: 1,
        },
        17,
    )
    .expect("rest maker ask");

    let match_res = book
        .submit_order(
            Order {
                order_id: format!("bid-{suffix}"),
                account_id: taker.clone(),
                side: Side::Bid,
                price_ticks: 1_000,
                qty_atomic: 10,
                seq: 2,
            },
            17,
        )
        .expect("match taker bid");
    assert_eq!(match_res.fills.len(), 1);
    assert_eq!(match_res.fills[0].quote_atomic, 10_000);
    assert_eq!(match_res.fills[0].taker_fee_atomic, 17);

    let corr_prefix = format!("corr-match-{suffix}");
    let receipts = settle_fills_postgres(&ledger, &match_res.fills, Side::Bid, &corr_prefix, 1)
        .await
        .expect("atomic settlement succeeds");
    assert_eq!(receipts.len(), 1);

    assert_eq!(get_balance(&pool, &base_account_id(&maker)).await, 90);
    assert_eq!(get_balance(&pool, &base_account_id(&taker)).await, 10);
    assert_eq!(get_balance(&pool, &quote_account_id(&maker)).await, 10_000);
    assert_eq!(
        get_balance(&pool, &quote_account_id(&taker)).await,
        50_000 - 10_017
    );
    assert_eq!(get_balance(&pool, SYS_FEE_QUOTE_ACCOUNT).await, fee_before + 17);

    let outbox_cnt: i64 = sqlx::query(
        "SELECT COUNT(*)::BIGINT AS cnt FROM audit_outbox WHERE correlation_id = $1 AND event_type = 'MATCH_FILL_SETTLED'",
    )
    .bind(format!("{corr_prefix}-1"))
    .fetch_one(&pool)
    .await
    .expect("query outbox")
    .get("cnt");
    assert_eq!(outbox_cnt, 1);

    // 2. Idempotent replay of exact same fill_id leaves balances & outbox untouched.
    let replay_receipts =
        settle_fills_postgres(&ledger, &match_res.fills, Side::Bid, &corr_prefix, 1)
            .await
            .expect("idempotent replay returns persisted receipt");
    assert_eq!(replay_receipts.len(), 1);
    assert_eq!(
        replay_receipts[0].base_entry.entry_id,
        receipts[0].base_entry.entry_id
    );
    assert_eq!(
        replay_receipts[0].quote_entry.entry_id,
        receipts[0].quote_entry.entry_id
    );
    assert_eq!(get_balance(&pool, &base_account_id(&maker)).await, 90);
    assert_eq!(get_balance(&pool, &quote_account_id(&maker)).await, 10_000);
    assert_eq!(get_balance(&pool, SYS_FEE_QUOTE_ACCOUNT).await, fee_before + 17);

    // 3. Conflicting fill_id payload returns LedgerError::IdempotencyConflict.
    let conflicting_base = vec![
        Posting {
            account_id: base_account_id(&maker),
            amount_atomic: -20,
        },
        Posting {
            account_id: base_account_id(&taker),
            amount_atomic: 20,
        },
    ];
    let conflict_err = ledger
        .settle_fill_atomic(&DurableFillSettlement {
            fill_id: &receipts[0].fill_id,
            correlation_id: "corr-conflict",
            description: "conflicting fill",
            base_postings: &conflicting_base,
            quote_postings: &receipts[0].quote_entry.postings,
        })
        .await
        .unwrap_err();
    assert!(matches!(conflict_err, LedgerError::IdempotencyConflict(_)));

    // 4. Insufficient quote balance on second leg rolls back BOTH base and quote legs cleanly.
    let mut book2 = OrderBook::new();
    book2
        .submit_order(
            Order {
                order_id: format!("ask2-{suffix}"),
                account_id: maker.clone(),
                side: Side::Ask,
                price_ticks: 1_000,
                qty_atomic: 10,
                seq: 3,
            },
            17,
        )
        .expect("rest maker ask2");
    let fail_match = book2
        .submit_order(
            Order {
                order_id: format!("bid2-{suffix}"),
                account_id: underfunded.clone(),
                side: Side::Bid,
                price_ticks: 1_000,
                qty_atomic: 10,
                seq: 4,
            },
            17,
        )
        .expect("match against underfunded taker");

    let fail_err = settle_fills_postgres(
        &ledger,
        &fail_match.fills,
        Side::Bid,
        &format!("corr-fail-{suffix}"),
        2,
    )
    .await
    .unwrap_err();
    assert!(matches!(
        fail_err,
        MatchingError::Ledger(LedgerError::InsufficientBalance { .. })
    ));

    // Verify maker base (first leg) and underfunded quote (second leg) were BOTH rolled back.
    assert_eq!(get_balance(&pool, &base_account_id(&maker)).await, 90);
    assert_eq!(get_balance(&pool, &base_account_id(&underfunded)).await, 0);
    assert_eq!(get_balance(&pool, &quote_account_id(&maker)).await, 10_000);
    assert_eq!(get_balance(&pool, &quote_account_id(&underfunded)).await, 5_000);
    assert_eq!(get_balance(&pool, SYS_FEE_QUOTE_ACCOUNT).await, fee_before + 17);

    // 5. PostgreSQL ledger invariants remain green.
    let inv = ledger
        .verify_invariants()
        .await
        .expect("verify invariants");
    assert!(inv.is_green(), "PostgreSQL invariants failed: {inv:?}");
}
