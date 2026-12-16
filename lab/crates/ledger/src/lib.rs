//! GC-EXCHANGE Double-Entry Ledger & Tamper-Evident Audit Bus (`GCEX-05`, `GCEX-10`).
//!
//! Uses integer atomic units (`i128`, zero floating point) and provides:
//! - `InMemoryLedger` for fast, deterministic `proptest` and unit verification.
//! - `PostgresLedger` (`sqlx`) with deterministic `ORDER BY account_id FOR UPDATE` row locking.
//! - `InMemoryAuditBus` and `RedisAuditBus` (`redis-rs` Streams) with SHA-256 hash-chaining.

#![allow(unexpected_cfgs)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use thiserror::Error;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountKind {
    /// Synthetic external omnibus/treasury counter-account (allowed to carry negative net balance).
    SystemOmnibus,
    /// Synthetic withdrawal escrow account (strictly non-negative).
    Escrow,
    /// Synthetic user liability account (strictly non-negative).
    UserLiability,
}

impl AccountKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SystemOmnibus => "SystemOmnibus",
            Self::Escrow => "Escrow",
            Self::UserLiability => "UserLiability",
        }
    }

    pub fn requires_non_negative(&self) -> bool {
        !matches!(self, Self::SystemOmnibus)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub account_id: String,
    pub asset: String,
    pub kind: AccountKind,
    pub balance_atomic: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Posting {
    pub account_id: String,
    /// Signed delta in atomic units: positive = credit, negative = debit.
    pub amount_atomic: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub entry_id: Uuid,
    pub idempotency_key: String,
    pub correlation_id: String,
    pub description: String,
    pub postings: Vec<Posting>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableWithdrawalApproval {
    pub intent_id: String,
    pub intent_digest_hex: String,
    pub status: String,
    pub approvers: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct DurableWithdrawalRequest<'a> {
    pub intent_id: &'a str,
    pub account_id: &'a str,
    pub asset: &'a str,
    pub amount_atomic: i64,
    pub destination: &'a str,
    pub nonce: u64,
    pub intent_digest_hex: &'a str,
    pub idempotency_key: &'a str,
    pub correlation_id: &'a str,
    pub velocity_cap_atomic: i64,
    pub velocity_window_secs: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct DurableFillSettlement<'a> {
    pub fill_id: &'a str,
    pub correlation_id: &'a str,
    pub description: &'a str,
    pub base_postings: &'a [Posting],
    pub quote_postings: &'a [Posting],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettledFillReceipt {
    pub fill_id: String,
    pub base_entry: JournalEntry,
    pub quote_entry: JournalEntry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LedgerInvariantReport {
    pub account_count: usize,
    pub entry_count: usize,
    pub total_balance_sum: i128,
    pub total_postings_sum: i128,
    pub negative_user_accounts: Vec<String>,
    pub conservation_holds: bool,
    pub non_negativity_holds: bool,
}

impl LedgerInvariantReport {
    pub fn is_green(&self) -> bool {
        self.conservation_holds && self.non_negativity_holds
    }
}

#[derive(Debug, Error)]
pub enum LedgerError {
    #[error("account '{0}' already exists")]
    AccountExists(String),

    #[error("account '{0}' not found")]
    AccountNotFound(String),

    #[error("journal entry must contain at least 2 non-zero postings")]
    InvalidPostings,

    #[error("unbalanced journal entry: postings sum to {0} instead of 0")]
    UnbalancedEntry(i128),

    #[error("mixed assets in single journal entry")]
    MixedAssets,

    #[error("insufficient balance in account '{account_id}': balance={balance}, delta={delta}")]
    InsufficientBalance {
        account_id: String,
        balance: i128,
        delta: i128,
    },

    #[error("idempotency key '{0}' reused with different postings")]
    IdempotencyConflict(String),

    #[error("integer overflow during ledger posting")]
    Overflow,

    #[error("database error: {0}")]
    Database(String),

    #[error("audit stream error: {0}")]
    Audit(String),
}

pub const MAX_ATOMIC_AMOUNT: i128 = i64::MAX as i128;

fn compute_postings_hash(postings: &[Posting]) -> String {
    let mut normalized: Vec<(&str, i128)> = postings
        .iter()
        .map(|p| (p.account_id.as_str(), p.amount_atomic))
        .collect();
    normalized.sort_by(|a, b| a.0.cmp(b.0).then(a.1.cmp(&b.1)));
    let mut hasher = Sha256::new();
    for (acct, amt) in normalized {
        hasher.update((acct.len() as u32).to_be_bytes());
        hasher.update(acct.as_bytes());
        hasher.update(amt.to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn validate_postings_shape(postings: &[Posting]) -> Result<(), LedgerError> {
    if postings.len() < 2
        || postings.iter().any(|p| {
            p.amount_atomic == 0
                || p.amount_atomic < -MAX_ATOMIC_AMOUNT
                || p.amount_atomic > MAX_ATOMIC_AMOUNT
        })
    {
        return Err(LedgerError::InvalidPostings);
    }
    let mut sum: i128 = 0;
    for p in postings {
        sum = sum.checked_add(p.amount_atomic).ok_or(LedgerError::Overflow)?;
    }
    if sum != 0 {
        return Err(LedgerError::UnbalancedEntry(sum));
    }
    Ok(())
}

/// Deterministic, thread-safe in-memory double-entry ledger (`H-005`).
#[derive(Clone, Default)]
pub struct InMemoryLedger {
    inner: Arc<Mutex<InMemoryState>>,
}

#[derive(Default)]
struct InMemoryState {
    accounts: BTreeMap<String, Account>,
    entries: Vec<JournalEntry>,
    idempotency: HashMap<String, (String, JournalEntry)>,
}

impl InMemoryLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn create_account(
        &self,
        account_id: impl Into<String>,
        asset: impl Into<String>,
        kind: AccountKind,
    ) -> Result<Account, LedgerError> {
        let account_id = account_id.into();
        let asset = asset.into();
        let mut guard = self.inner.lock().expect("ledger mutex poisoned");
        if guard.accounts.contains_key(&account_id) {
            return Err(LedgerError::AccountExists(account_id));
        }
        let account = Account {
            account_id: account_id.clone(),
            asset,
            kind,
            balance_atomic: 0,
        };
        guard.accounts.insert(account_id, account.clone());
        Ok(account)
    }

    pub fn get_balance(&self, account_id: &str) -> Result<i128, LedgerError> {
        let guard = self.inner.lock().expect("ledger mutex poisoned");
        guard
            .accounts
            .get(account_id)
            .map(|a| a.balance_atomic)
            .ok_or_else(|| LedgerError::AccountNotFound(account_id.to_string()))
    }

    /// Atomically posts a balanced double-entry journal entry with idempotency enforcement.
    pub fn post_entry(
        &self,
        idempotency_key: impl Into<String>,
        correlation_id: impl Into<String>,
        description: impl Into<String>,
        postings: Vec<Posting>,
    ) -> Result<JournalEntry, LedgerError> {
        validate_postings_shape(&postings)?;
        let idempotency_key = idempotency_key.into();
        let payload_hash = compute_postings_hash(&postings);

        let mut guard = self.inner.lock().expect("ledger mutex poisoned");

        if let Some((existing_hash, existing_entry)) = guard.idempotency.get(&idempotency_key) {
            if *existing_hash == payload_hash {
                return Ok(existing_entry.clone());
            }
            return Err(LedgerError::IdempotencyConflict(idempotency_key));
        }

        // Aggregate per-account net deltas in deterministic BTreeMap order.
        let mut deltas: BTreeMap<String, i128> = BTreeMap::new();
        let mut expected_asset: Option<String> = None;

        for p in &postings {
            let acct = guard
                .accounts
                .get(&p.account_id)
                .ok_or_else(|| LedgerError::AccountNotFound(p.account_id.clone()))?;
            match &expected_asset {
                Some(a) if a != &acct.asset => return Err(LedgerError::MixedAssets),
                None => expected_asset = Some(acct.asset.clone()),
                _ => {}
            }
            let entry = deltas.entry(p.account_id.clone()).or_insert(0);
            *entry = entry.checked_add(p.amount_atomic).ok_or(LedgerError::Overflow)?;
        }

        // Validate all resulting balances BEFORE mutating any account (atomic all-or-nothing).
        for (acct_id, delta) in &deltas {
            let acct = guard.accounts.get(acct_id).expect("verified above");
            let next_bal = acct
                .balance_atomic
                .checked_add(*delta)
                .ok_or(LedgerError::Overflow)?;
            if acct.kind.requires_non_negative() && next_bal < 0 {
                return Err(LedgerError::InsufficientBalance {
                    account_id: acct_id.clone(),
                    balance: acct.balance_atomic,
                    delta: *delta,
                });
            }
        }

        // Apply deltas.
        for (acct_id, delta) in deltas {
            let acct = guard.accounts.get_mut(&acct_id).expect("verified above");
            acct.balance_atomic += delta;
        }

        let entry = JournalEntry {
            entry_id: Uuid::new_v4(),
            idempotency_key: idempotency_key.clone(),
            correlation_id: correlation_id.into(),
            description: description.into(),
            postings,
            created_at: Utc::now(),
        };
        guard.entries.push(entry.clone());
        guard
            .idempotency
            .insert(idempotency_key, (payload_hash, entry.clone()));

        Ok(entry)
    }

    pub fn verify_invariants(&self) -> LedgerInvariantReport {
        let guard = self.inner.lock().expect("ledger mutex poisoned");
        let balance_sum = guard
            .accounts
            .values()
            .try_fold(0i128, |acc, a| acc.checked_add(a.balance_atomic));
        let postings_sum = guard
            .entries
            .iter()
            .flat_map(|e| e.postings.iter())
            .try_fold(0i128, |acc, p| acc.checked_add(p.amount_atomic));
        let (total_balance_sum, total_postings_sum, sums_valid) =
            match (balance_sum, postings_sum) {
                (Some(b), Some(p)) => (b, p, b == 0 && p == 0),
                (b, p) => (b.unwrap_or(0), p.unwrap_or(0), false),
            };
        let negative_user_accounts: Vec<String> = guard
            .accounts
            .values()
            .filter(|a| a.kind.requires_non_negative() && a.balance_atomic < 0)
            .map(|a| a.account_id.clone())
            .collect();

        LedgerInvariantReport {
            account_count: guard.accounts.len(),
            entry_count: guard.entries.len(),
            total_balance_sum,
            total_postings_sum,
            conservation_holds: sums_valid,
            non_negativity_holds: negative_user_accounts.is_empty(),
            negative_user_accounts,
        }
    }
}

/// PostgreSQL 16 double-entry ledger backed by `sqlx` with deterministic row lock ordering.
pub struct PostgresLedger {
    pool: PgPool,
}

impl PostgresLedger {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> PgPool {
        self.pool.clone()
    }

    pub async fn run_migrations(&self) -> Result<(), LedgerError> {
        let sql = include_str!("../migrations/0001_init.sql");
        sqlx::raw_sql(sql)
            .execute(&self.pool)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(())
    }

    pub async fn create_account(
        &self,
        account_id: &str,
        asset: &str,
        kind: AccountKind,
    ) -> Result<(), LedgerError> {
        sqlx::query(
            "INSERT INTO accounts (account_id, asset, kind, balance_atomic) VALUES ($1, $2, $3, 0)",
        )
        .bind(account_id)
        .bind(asset)
        .bind(kind.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(())
    }

    pub async fn ensure_account(
        &self,
        account_id: &str,
        asset: &str,
        kind: AccountKind,
    ) -> Result<(), LedgerError> {
        sqlx::query(
            "INSERT INTO accounts (account_id, asset, kind, balance_atomic) VALUES ($1, $2, $3, 0) ON CONFLICT (account_id) DO NOTHING",
        )
        .bind(account_id)
        .bind(asset)
        .bind(kind.as_str())
        .execute(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(())
    }

    pub async fn create_account_with_audit(
        &self,
        account_id: &str,
        asset: &str,
        kind: AccountKind,
        correlation_id: &str,
    ) -> Result<Account, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        let result = sqlx::query(
            "INSERT INTO accounts (account_id, asset, kind, balance_atomic) VALUES ($1, $2, $3, 0) RETURNING balance_atomic",
        )
        .bind(account_id)
        .bind(asset)
        .bind(kind.as_str())
        .fetch_one(&mut *tx)
        .await;

        let balance_atomic: i64 = match result {
            Ok(row) => row.get("balance_atomic"),
            Err(sqlx::Error::Database(db_err)) if db_err.is_unique_violation() => {
                return Err(LedgerError::AccountExists(account_id.to_string()));
            }
            Err(err) => return Err(LedgerError::Database(err.to_string())),
        };

        sqlx::query(
            "INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1, 'ACCOUNT_CREATED', $2)",
        )
        .bind(correlation_id)
        .bind(serde_json::json!({
            "account_id": account_id,
            "asset": asset,
            "kind": kind,
            "balance_atomic": balance_atomic,
        }).to_string())
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        Ok(Account {
            account_id: account_id.to_string(),
            asset: asset.to_string(),
            kind,
            balance_atomic: i128::from(balance_atomic),
        })
    }

    /// Executes an atomic double-entry posting with deterministic `ORDER BY account_id FOR UPDATE` locking.
    pub async fn post_entry(
        &self,
        idempotency_key: &str,
        correlation_id: &str,
        description: &str,
        postings: Vec<Posting>,
    ) -> Result<JournalEntry, LedgerError> {
        self.post_entry_inner(idempotency_key, correlation_id, description, postings, None)
            .await
    }

    /// Atomically commits a double-entry posting and an `audit_outbox` row in the same
    /// PostgreSQL transaction. On an idempotent replay hit, returns the persisted entry
    /// without inserting a duplicate outbox row.
    pub async fn post_entry_with_audit(
        &self,
        idempotency_key: &str,
        correlation_id: &str,
        description: &str,
        postings: Vec<Posting>,
        event_type: &str,
    ) -> Result<JournalEntry, LedgerError> {
        self.post_entry_inner(
            idempotency_key,
            correlation_id,
            description,
            postings,
            Some(event_type),
        )
        .await
    }

    async fn post_entry_inner(
        &self,
        idempotency_key: &str,
        correlation_id: &str,
        description: &str,
        postings: Vec<Posting>,
        audit_event_type: Option<&str>,
    ) -> Result<JournalEntry, LedgerError> {
        validate_postings_shape(&postings)?;
        let payload_hash = compute_postings_hash(&postings);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        // Serialize concurrent transactions sharing the same idempotency_key so they
        // never race on INSERT and fail with PostgreSQL unique-violation 23505.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(idempotency_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        // Check idempotency key inside the transaction.
        if let Some(row) = sqlx::query(
            "SELECT entry_id, correlation_id, description, payload_hash, created_at FROM journal_entries WHERE idempotency_key = $1",
        )
        .bind(idempotency_key)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?
        {
            let existing_hash: String = row.get("payload_hash");
            if existing_hash != payload_hash {
                return Err(LedgerError::IdempotencyConflict(
                    idempotency_key.to_string(),
                ));
            }
            let entry_id: Uuid = row.get("entry_id");
            let persisted_correlation_id: String = row.get("correlation_id");
            let persisted_description: String = row.get("description");
            let created_at: DateTime<Utc> = row.get("created_at");
            let persisted_postings = Self::fetch_entry_postings_tx(&mut tx, entry_id).await?;

            tx.commit()
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
            return Ok(JournalEntry {
                entry_id,
                idempotency_key: idempotency_key.to_string(),
                correlation_id: persisted_correlation_id,
                description: persisted_description,
                postings: persisted_postings,
                created_at,
            });
        }

        // Aggregate per-account deltas in sorted order to guarantee deterministic row locking.
        let mut deltas: BTreeMap<String, i64> = BTreeMap::new();
        for p in &postings {
            let amt = i64::try_from(p.amount_atomic).map_err(|_| LedgerError::Overflow)?;
            let e = deltas.entry(p.account_id.clone()).or_insert(0);
            *e = e.checked_add(amt).ok_or(LedgerError::Overflow)?;
        }
        let locked_ids: Vec<String> = deltas.keys().cloned().collect();

        let rows = sqlx::query(
            "SELECT account_id, asset, kind, balance_atomic FROM accounts WHERE account_id = ANY($1) ORDER BY account_id FOR UPDATE",
        )
        .bind(&locked_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        if rows.len() != locked_ids.len() {
            return Err(LedgerError::AccountNotFound(
                "one or more accounts missing".to_string(),
            ));
        }

        let mut expected_asset: Option<String> = None;
        for row in &rows {
            let acct_id: String = row.get("account_id");
            let asset: String = row.get("asset");
            let kind: String = row.get("kind");
            let bal: i64 = row.get("balance_atomic");
            let delta = deltas[&acct_id];

            match &expected_asset {
                Some(a) if a != &asset => return Err(LedgerError::MixedAssets),
                None => expected_asset = Some(asset),
                _ => {}
            }

            let next_bal = bal.checked_add(delta).ok_or(LedgerError::Overflow)?;
            if kind != "SystemOmnibus" && next_bal < 0 {
                return Err(LedgerError::InsufficientBalance {
                    account_id: acct_id,
                    balance: i128::from(bal),
                    delta: i128::from(delta),
                });
            }
        }

        let entry_id = Uuid::new_v4();
        let created_at = Utc::now();

        Self::insert_journal_entry_tx(
            &mut tx,
            entry_id,
            idempotency_key,
            correlation_id,
            description,
            &payload_hash,
            created_at,
            &postings,
            &deltas,
        )
        .await?;

        let entry = JournalEntry {
            entry_id,
            idempotency_key: idempotency_key.to_string(),
            correlation_id: correlation_id.to_string(),
            description: description.to_string(),
            postings,
            created_at,
        };

        if let Some(event_type) = audit_event_type {
            let payload_json = serde_json::to_string(&entry)
                .map_err(|e| LedgerError::Database(e.to_string()))?;
            sqlx::query(
                "INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1, $2, $3)",
            )
            .bind(correlation_id)
            .bind(event_type)
            .bind(&payload_json)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        Ok(entry)
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_journal_entry_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        entry_id: Uuid,
        idempotency_key: &str,
        correlation_id: &str,
        description: &str,
        payload_hash: &str,
        created_at: DateTime<Utc>,
        postings: &[Posting],
        deltas: &BTreeMap<String, i64>,
    ) -> Result<(), LedgerError> {
        sqlx::query(
            "INSERT INTO journal_entries (entry_id, idempotency_key, correlation_id, description, payload_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(entry_id)
        .bind(idempotency_key)
        .bind(correlation_id)
        .bind(description)
        .bind(payload_hash)
        .bind(created_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO idempotency_keys (idempotency_key, entry_id, payload_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(idempotency_key)
        .bind(entry_id)
        .bind(payload_hash)
        .bind(created_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        for p in postings {
            let amt = i64::try_from(p.amount_atomic).map_err(|_| LedgerError::Overflow)?;
            sqlx::query(
                "INSERT INTO postings (entry_id, account_id, amount_atomic) VALUES ($1, $2, $3)",
            )
            .bind(entry_id)
            .bind(&p.account_id)
            .bind(amt)
            .execute(&mut **tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        }

        for (acct_id, delta) in deltas {
            sqlx::query("UPDATE accounts SET balance_atomic = balance_atomic + $1 WHERE account_id = $2")
                .bind(*delta)
                .bind(acct_id)
                .execute(&mut **tx)
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
        }

        Ok(())
    }

    async fn fetch_entry_postings_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        entry_id: Uuid,
    ) -> Result<Vec<Posting>, LedgerError> {
        let posting_rows = sqlx::query(
            "SELECT account_id, amount_atomic FROM postings WHERE entry_id = $1 ORDER BY id",
        )
        .bind(entry_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        Ok(posting_rows
            .into_iter()
            .map(|r| {
                let amt: i64 = r.get("amount_atomic");
                Posting {
                    account_id: r.get("account_id"),
                    amount_atomic: i128::from(amt),
                }
            })
            .collect())
    }

    async fn fetch_journal_entry_by_id_tx(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        entry_id: Uuid,
    ) -> Result<JournalEntry, LedgerError> {
        let row = sqlx::query(
            "SELECT idempotency_key, correlation_id, description, created_at FROM journal_entries WHERE entry_id = $1",
        )
        .bind(entry_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        let postings = Self::fetch_entry_postings_tx(tx, entry_id).await?;
        Ok(JournalEntry {
            entry_id,
            idempotency_key: row.get("idempotency_key"),
            correlation_id: row.get("correlation_id"),
            description: row.get("description"),
            postings,
            created_at: row.get("created_at"),
        })
    }

    /// Atomically settles both base and quote legs of a matching fill in a single PostgreSQL
    /// transaction, enforcing idempotency via `settled_fills`, asset homogeneity, conservation,
    /// non-negativity, and writing one `MATCH_FILL_SETTLED` event to `audit_outbox`.
    pub async fn settle_fill_atomic(
        &self,
        req: &DurableFillSettlement<'_>,
    ) -> Result<SettledFillReceipt, LedgerError> {
        validate_postings_shape(req.base_postings)?;
        validate_postings_shape(req.quote_postings)?;

        let base_hash = compute_postings_hash(req.base_postings);
        let quote_hash = compute_postings_hash(req.quote_postings);
        let mut combined_hasher = Sha256::new();
        combined_hasher.update(base_hash.as_bytes());
        combined_hasher.update(b":");
        combined_hasher.update(quote_hash.as_bytes());
        let payload_hash = hex::encode(combined_hasher.finalize());

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 99))")
            .bind(req.fill_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        if let Some(row) = sqlx::query(
            "SELECT base_entry_id, quote_entry_id, payload_hash, created_at FROM settled_fills WHERE fill_id = $1",
        )
        .bind(req.fill_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?
        {
            let existing_hash: String = row.get("payload_hash");
            if existing_hash != payload_hash {
                return Err(LedgerError::IdempotencyConflict(req.fill_id.to_string()));
            }
            let base_entry_id: Uuid = row.get("base_entry_id");
            let quote_entry_id: Uuid = row.get("quote_entry_id");
            let base_entry = Self::fetch_journal_entry_by_id_tx(&mut tx, base_entry_id).await?;
            let quote_entry = Self::fetch_journal_entry_by_id_tx(&mut tx, quote_entry_id).await?;
            tx.commit()
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
            return Ok(SettledFillReceipt {
                fill_id: req.fill_id.to_string(),
                base_entry,
                quote_entry,
            });
        }

        let mut base_deltas: BTreeMap<String, i64> = BTreeMap::new();
        let mut quote_deltas: BTreeMap<String, i64> = BTreeMap::new();
        let mut deltas: BTreeMap<String, i64> = BTreeMap::new();
        let mut base_accounts: BTreeSet<String> = BTreeSet::new();
        let mut quote_accounts: BTreeSet<String> = BTreeSet::new();

        for p in req.base_postings {
            let amt = i64::try_from(p.amount_atomic).map_err(|_| LedgerError::Overflow)?;
            base_accounts.insert(p.account_id.clone());
            let be = base_deltas.entry(p.account_id.clone()).or_insert(0);
            *be = be.checked_add(amt).ok_or(LedgerError::Overflow)?;
            let de = deltas.entry(p.account_id.clone()).or_insert(0);
            *de = de.checked_add(amt).ok_or(LedgerError::Overflow)?;
        }
        for p in req.quote_postings {
            let amt = i64::try_from(p.amount_atomic).map_err(|_| LedgerError::Overflow)?;
            quote_accounts.insert(p.account_id.clone());
            let qe = quote_deltas.entry(p.account_id.clone()).or_insert(0);
            *qe = qe.checked_add(amt).ok_or(LedgerError::Overflow)?;
            let de = deltas.entry(p.account_id.clone()).or_insert(0);
            *de = de.checked_add(amt).ok_or(LedgerError::Overflow)?;
        }

        if !base_accounts.is_disjoint(&quote_accounts) {
            return Err(LedgerError::MixedAssets);
        }

        let locked_ids: Vec<String> = deltas.keys().cloned().collect();
        let rows = sqlx::query(
            "SELECT account_id, asset, kind, balance_atomic FROM accounts WHERE account_id = ANY($1) ORDER BY account_id FOR UPDATE",
        )
        .bind(&locked_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        if rows.len() != locked_ids.len() {
            return Err(LedgerError::AccountNotFound(
                "one or more settlement accounts missing".to_string(),
            ));
        }

        let mut base_asset: Option<String> = None;
        let mut quote_asset: Option<String> = None;
        for row in &rows {
            let acct_id: String = row.get("account_id");
            let asset: String = row.get("asset");
            let kind: String = row.get("kind");
            let bal: i64 = row.get("balance_atomic");
            let delta = deltas[&acct_id];

            if base_accounts.contains(&acct_id) {
                match &base_asset {
                    Some(a) if a != &asset => return Err(LedgerError::MixedAssets),
                    None => base_asset = Some(asset.clone()),
                    _ => {}
                }
            }
            if quote_accounts.contains(&acct_id) {
                match &quote_asset {
                    Some(a) if a != &asset => return Err(LedgerError::MixedAssets),
                    None => quote_asset = Some(asset.clone()),
                    _ => {}
                }
            }

            let next_bal = bal.checked_add(delta).ok_or(LedgerError::Overflow)?;
            if kind != "SystemOmnibus" && next_bal < 0 {
                return Err(LedgerError::InsufficientBalance {
                    account_id: acct_id,
                    balance: i128::from(bal),
                    delta: i128::from(delta),
                });
            }
        }

        if base_asset == quote_asset {
            return Err(LedgerError::MixedAssets);
        }

        let base_entry_id = Uuid::new_v4();
        let quote_entry_id = Uuid::new_v4();
        let created_at = Utc::now();
        let base_idem_key = format!("fill-base-{}", req.fill_id);
        let quote_idem_key = format!("fill-quote-{}", req.fill_id);
        let base_desc = format!("{} (base)", req.description);
        let quote_desc = format!("{} (quote)", req.description);

        Self::insert_journal_entry_tx(
            &mut tx,
            base_entry_id,
            &base_idem_key,
            req.correlation_id,
            &base_desc,
            &base_hash,
            created_at,
            req.base_postings,
            &base_deltas,
        )
        .await?;

        Self::insert_journal_entry_tx(
            &mut tx,
            quote_entry_id,
            &quote_idem_key,
            req.correlation_id,
            &quote_desc,
            &quote_hash,
            created_at,
            req.quote_postings,
            &quote_deltas,
        )
        .await?;

        sqlx::query(
            "INSERT INTO settled_fills (fill_id, base_entry_id, quote_entry_id, payload_hash, created_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(req.fill_id)
        .bind(base_entry_id)
        .bind(quote_entry_id)
        .bind(&payload_hash)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        let receipt = SettledFillReceipt {
            fill_id: req.fill_id.to_string(),
            base_entry: JournalEntry {
                entry_id: base_entry_id,
                idempotency_key: base_idem_key,
                correlation_id: req.correlation_id.to_string(),
                description: base_desc,
                postings: req.base_postings.to_vec(),
                created_at,
            },
            quote_entry: JournalEntry {
                entry_id: quote_entry_id,
                idempotency_key: quote_idem_key,
                correlation_id: req.correlation_id.to_string(),
                description: quote_desc,
                postings: req.quote_postings.to_vec(),
                created_at,
            },
        };

        let audit_payload = serde_json::to_string(&receipt)
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        sqlx::query(
            "INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1, 'MATCH_FILL_SETTLED', $2)",
        )
        .bind(req.correlation_id)
        .bind(&audit_payload)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        Ok(receipt)
    }

    pub async fn submit_durable_withdrawal(
        &self,
        req: &DurableWithdrawalRequest<'_>,
    ) -> Result<JournalEntry, LedgerError> {
        if req.amount_atomic <= 0 {
            return Err(LedgerError::InvalidPostings);
        }
        let nonce_i64 = i64::try_from(req.nonce).map_err(|_| LedgerError::Overflow)?;
        let neg_amount = req
            .amount_atomic
            .checked_neg()
            .ok_or(LedgerError::Overflow)?;

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(req.intent_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1))")
            .bind(format!("{}:{}", req.account_id, req.nonce))
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 2))")
            .bind(req.idempotency_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        if sqlx::query(
            "SELECT 1 FROM withdrawal_intents WHERE intent_id = $1 OR (account_id = $2 AND nonce = $3)",
        )
        .bind(req.intent_id)
        .bind(req.account_id)
        .bind(nonce_i64)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?
        .is_some()
        {
            return Err(LedgerError::IdempotencyConflict(format!(
                "replay detected for withdrawal intent '{}' or account '{}' nonce {}",
                req.intent_id, req.account_id, req.nonce
            )));
        }

        if sqlx::query("SELECT 1 FROM journal_entries WHERE idempotency_key = $1")
            .bind(req.idempotency_key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?
            .is_some()
        {
            return Err(LedgerError::IdempotencyConflict(
                req.idempotency_key.to_string(),
            ));
        }

        let cutoff = Utc::now() - chrono::Duration::seconds(req.velocity_window_secs);
        let velocity_row = sqlx::query(
            "SELECT COALESCE(SUM(amount_atomic), 0)::BIGINT AS used FROM withdrawal_intents WHERE created_at >= $1 AND status <> 'Rejected'",
        )
        .bind(cutoff)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let used: i64 = velocity_row.get("used");
        let next_used = used
            .checked_add(req.amount_atomic)
            .ok_or(LedgerError::Overflow)?;
        if next_used > req.velocity_cap_atomic {
            return Err(LedgerError::InsufficientBalance {
                account_id: "velocity_window".to_string(),
                balance: i128::from(req.velocity_cap_atomic.saturating_sub(used)),
                delta: i128::from(req.amount_atomic),
            });
        }

        let escrow_id = format!("escrow_withdraw_{}", req.asset);
        let locked_ids = vec![req.account_id.to_string(), escrow_id.clone()];
        let rows = sqlx::query(
            "SELECT account_id, asset, kind, balance_atomic FROM accounts WHERE account_id = ANY($1) ORDER BY account_id FOR UPDATE",
        )
        .bind(&locked_ids)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        if rows.len() != locked_ids.len() {
            return Err(LedgerError::AccountNotFound(
                "withdrawal account or escrow missing".to_string(),
            ));
        }

        let mut account_balance: Option<i64> = None;
        for row in &rows {
            let acct_id: String = row.get("account_id");
            let acct_asset: String = row.get("asset");
            if acct_asset != req.asset {
                return Err(LedgerError::MixedAssets);
            }
            if acct_id == req.account_id {
                account_balance = Some(row.get("balance_atomic"));
            }
        }
        let account_balance = account_balance
            .ok_or_else(|| LedgerError::AccountNotFound(req.account_id.to_string()))?;
        let next_balance = account_balance
            .checked_sub(req.amount_atomic)
            .ok_or(LedgerError::Overflow)?;
        if next_balance < 0 {
            return Err(LedgerError::InsufficientBalance {
                account_id: req.account_id.to_string(),
                balance: i128::from(account_balance),
                delta: i128::from(neg_amount),
            });
        }

        let postings = vec![
            Posting {
                account_id: req.account_id.to_string(),
                amount_atomic: i128::from(neg_amount),
            },
            Posting {
                account_id: escrow_id.clone(),
                amount_atomic: i128::from(req.amount_atomic),
            },
        ];
        let payload_hash = compute_postings_hash(&postings);
        let deltas = BTreeMap::from([
            (req.account_id.to_string(), neg_amount),
            (escrow_id, req.amount_atomic),
        ]);
        let entry_id = Uuid::new_v4();
        let created_at = Utc::now();
        let description = "lock withdrawal";

        Self::insert_journal_entry_tx(
            &mut tx,
            entry_id,
            req.idempotency_key,
            req.correlation_id,
            description,
            &payload_hash,
            created_at,
            &postings,
            &deltas,
        )
        .await?;

        sqlx::query(
            "INSERT INTO withdrawal_intents (intent_id, account_id, asset, amount_atomic, destination, nonce, intent_digest_hex, status, escrow_entry_id, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'Pending',$8,$9,$9)",
        )
        .bind(req.intent_id)
        .bind(req.account_id)
        .bind(req.asset)
        .bind(req.amount_atomic)
        .bind(req.destination)
        .bind(nonce_i64)
        .bind(req.intent_digest_hex)
        .bind(entry_id)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1,'WITHDRAWAL_REQUESTED',$2)",
        )
        .bind(req.correlation_id)
        .bind(
            serde_json::json!({
                "intent_id": req.intent_id,
                "ledger_entry_id": entry_id,
                "intent_digest_hex": req.intent_digest_hex,
            })
            .to_string(),
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(JournalEntry {
            entry_id,
            idempotency_key: req.idempotency_key.to_string(),
            correlation_id: req.correlation_id.to_string(),
            description: description.to_string(),
            postings,
            created_at,
        })
    }

    pub async fn approve_durable_withdrawal(
        &self,
        intent_id: &str,
        approver: &str,
        min_approvals: usize,
        correlation_id: &str,
    ) -> Result<DurableWithdrawalApproval, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        let row = sqlx::query(
            "SELECT status, escrow_entry_id, intent_digest_hex FROM withdrawal_intents WHERE intent_id = $1 FOR UPDATE",
        )
        .bind(intent_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let Some(row) = row else {
            return Err(LedgerError::AccountNotFound(intent_id.to_string()));
        };
        let status: String = row.get("status");
        let escrow: Option<Uuid> = row.get("escrow_entry_id");
        let intent_digest_hex: String = row.get("intent_digest_hex");
        if status != "Pending" || escrow.is_none() {
            return Err(LedgerError::Database(format!(
                "invalid withdrawal state: {status}"
            )));
        }

        let insert_res = sqlx::query(
            "INSERT INTO withdrawal_approvals (intent_id, approver) VALUES ($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(intent_id)
        .bind(approver)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        if insert_res.rows_affected() == 0 {
            return Err(LedgerError::IdempotencyConflict(format!(
                "duplicate approval by {approver} for {intent_id}"
            )));
        }

        let count_row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS approval_count FROM withdrawal_approvals WHERE intent_id = $1",
        )
        .bind(intent_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let approval_count: i64 = count_row.get("approval_count");
        let next_status = if approval_count as usize >= min_approvals {
            "Approved"
        } else {
            "Pending"
        };
        sqlx::query("UPDATE withdrawal_intents SET status = $1, updated_at = NOW() WHERE intent_id = $2")
            .bind(next_status)
            .bind(intent_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        let approver_rows = sqlx::query(
            "SELECT approver FROM withdrawal_approvals WHERE intent_id = $1 ORDER BY approver",
        )
        .bind(intent_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let approvers: Vec<String> = approver_rows.into_iter().map(|r| r.get("approver")).collect();
        sqlx::query(
            "INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1,'WITHDRAWAL_APPROVED_VOTE',$2)",
        )
        .bind(correlation_id)
        .bind(
            serde_json::json!({
                "intent_id": intent_id,
                "approver": approver,
                "status": next_status
            })
            .to_string(),
        )
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(DurableWithdrawalApproval {
            intent_id: intent_id.to_string(),
            intent_digest_hex,
            status: next_status.to_string(),
            approvers,
        })
    }

    pub async fn sign_durable_withdrawal(
        &self,
        intent_id: &str,
        signature_hex: &str,
        receipt_json: &str,
        correlation_id: &str,
    ) -> Result<(), LedgerError> {
        let mut tx = self.pool.begin().await.map_err(|e| LedgerError::Database(e.to_string()))?;
        let updated = sqlx::query("UPDATE withdrawal_intents SET status='Signed', signature_hex=$1, receipt_json=$2, updated_at=NOW() WHERE intent_id=$3 AND status='Approved'")
            .bind(signature_hex).bind(receipt_json).bind(intent_id)
            .execute(&mut *tx).await.map_err(|e| LedgerError::Database(e.to_string()))?;
        if updated.rows_affected() != 1 {
            return Err(LedgerError::Database(format!("withdrawal {intent_id} is not in Approved state")));
        }
        sqlx::query("INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1,'WITHDRAWAL_FROST_SIGNED',$2)")
            .bind(correlation_id).bind(receipt_json)
            .execute(&mut *tx).await.map_err(|e| LedgerError::Database(e.to_string()))?;
        tx.commit().await.map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(())
    }

    pub async fn append_audit_outbox(
        &self,
        correlation_id: &str,
        event_type: &str,
        payload_json: &str,
    ) -> Result<(), LedgerError> {
        sqlx::query("INSERT INTO audit_outbox (correlation_id, event_type, payload_json) VALUES ($1,$2,$3)")
            .bind(correlation_id).bind(event_type).bind(payload_json)
            .execute(&self.pool).await.map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(())
    }

    pub async fn verify_invariants(&self) -> Result<LedgerInvariantReport, LedgerError> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS acct_cnt, COALESCE(SUM(balance_atomic), 0)::BIGINT AS bal_sum FROM accounts",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let acct_cnt: i64 = row.get("acct_cnt");
        let bal_sum: i64 = row.get("bal_sum");

        let p_row = sqlx::query(
            "SELECT (SELECT COUNT(*)::BIGINT FROM journal_entries) AS entry_cnt, COALESCE(SUM(amount_atomic), 0)::BIGINT AS post_sum FROM postings",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let entry_cnt: i64 = p_row.get("entry_cnt");
        let post_sum: i64 = p_row.get("post_sum");

        let neg_rows = sqlx::query(
            "SELECT account_id FROM accounts WHERE kind <> 'SystemOmnibus' AND balance_atomic < 0",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        let negative_user_accounts: Vec<String> =
            neg_rows.into_iter().map(|r| r.get("account_id")).collect();

        Ok(LedgerInvariantReport {
            account_count: acct_cnt as usize,
            entry_count: entry_cnt as usize,
            total_balance_sum: i128::from(bal_sum),
            total_postings_sum: i128::from(post_sum),
            conservation_holds: bal_sum == 0 && post_sum == 0,
            non_negativity_holds: negative_user_accounts.is_empty(),
            negative_user_accounts,
        })
    }
}

/// Hash-chained, correlation-ID-linked audit event (`H-010`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub correlation_id: String,
    pub event_type: String,
    pub payload_json: String,
    pub prev_hash: String,
    pub entry_hash: String,
    pub timestamp: DateTime<Utc>,
}

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn compute_audit_hash(
    seq: u64,
    correlation_id: &str,
    event_type: &str,
    payload_json: &str,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"GCEX-V1-AUDIT-CHAIN");
    hasher.update(seq.to_be_bytes());
    hasher.update((correlation_id.len() as u32).to_be_bytes());
    hasher.update(correlation_id.as_bytes());
    hasher.update((event_type.len() as u32).to_be_bytes());
    hasher.update(event_type.as_bytes());
    hasher.update((payload_json.len() as u32).to_be_bytes());
    hasher.update(payload_json.as_bytes());
    hasher.update(prev_hash.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verifies that an ordered slice of audit events forms an unbroken SHA-256 hash chain.
pub fn verify_audit_chain(events: &[AuditEvent]) -> bool {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, ev) in events.iter().enumerate() {
        let expected_seq = (idx as u64) + 1;
        if ev.seq != expected_seq || ev.prev_hash != expected_prev {
            return false;
        }
        let recomputed = compute_audit_hash(
            ev.seq,
            &ev.correlation_id,
            &ev.event_type,
            &ev.payload_json,
            &ev.prev_hash,
        );
        if ev.entry_hash != recomputed {
            return false;
        }
        expected_prev = ev.entry_hash.clone();
    }
    true
}

/// Thread-safe in-memory tamper-evident audit bus.
#[derive(Clone, Default)]
pub struct InMemoryAuditBus {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl InMemoryAuditBus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(
        &self,
        correlation_id: impl Into<String>,
        event_type: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> AuditEvent {
        let mut guard = self.events.lock().expect("audit bus mutex poisoned");
        let seq = (guard.len() as u64) + 1;
        let prev_hash = guard
            .last()
            .map(|e| e.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let correlation_id = correlation_id.into();
        let event_type = event_type.into();
        let payload_json = payload_json.into();
        let entry_hash =
            compute_audit_hash(seq, &correlation_id, &event_type, &payload_json, &prev_hash);
        let ev = AuditEvent {
            seq,
            correlation_id,
            event_type,
            payload_json,
            prev_hash,
            entry_hash,
            timestamp: Utc::now(),
        };
        guard.push(ev.clone());
        ev
    }

    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit bus mutex poisoned").clone()
    }

    pub fn verify_chain(&self) -> bool {
        verify_audit_chain(&self.snapshot())
    }
}

/// Redis Streams (`XADD`) audit publisher for live Docker Compose lab runs.
pub struct RedisAuditBus {
    client: redis::Client,
    stream_key: String,
    state: Arc<AsyncMutex<(u64, String)>>,
}

impl RedisAuditBus {
    pub fn new(redis_url: &str, stream_key: impl Into<String>) -> Result<Self, LedgerError> {
        let client = redis::Client::open(redis_url).map_err(|e| LedgerError::Audit(e.to_string()))?;
        Ok(Self {
            client,
            stream_key: stream_key.into(),
            state: Arc::new(AsyncMutex::new((0, GENESIS_HASH.to_string()))),
        })
    }

    pub fn stream_key(&self) -> &str {
        &self.stream_key
    }

    /// Recovers `(last_seq, last_entry_hash)` from the persisted Redis stream tail
    /// (`XREVRANGE <stream_key> + - COUNT 1`) so a restarted publisher resumes the chain.
    pub async fn recover_from_stream(&self) -> Result<(u64, String), LedgerError> {
        let mut guard = self.state.lock().await;
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;

        let reply: redis::streams::StreamRangeReply = redis::cmd("XREVRANGE")
            .arg(&self.stream_key)
            .arg("+")
            .arg("-")
            .arg("COUNT")
            .arg(1)
            .query_async(&mut conn)
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;

        let recovered = if let Some(last) = reply.ids.first() {
            let seq_str: String = last
                .get("seq")
                .ok_or_else(|| LedgerError::Audit("missing 'seq' field in stream tail".into()))?;
            let seq: u64 = seq_str
                .parse()
                .map_err(|e| LedgerError::Audit(format!("invalid 'seq' in stream tail: {e}")))?;
            let entry_hash: String = last.get("entry_hash").ok_or_else(|| {
                LedgerError::Audit("missing 'entry_hash' field in stream tail".into())
            })?;
            (seq, entry_hash)
        } else {
            (0, GENESIS_HASH.to_string())
        };

        *guard = recovered.clone();
        Ok(recovered)
    }

    pub async fn append(
        &self,
        correlation_id: &str,
        event_type: &str,
        payload_json: &str,
    ) -> Result<AuditEvent, LedgerError> {
        let mut guard = self.state.lock().await;
        let seq = guard.0 + 1;
        let prev_hash = guard.1.clone();
        let entry_hash =
            compute_audit_hash(seq, correlation_id, event_type, payload_json, &prev_hash);

        let timestamp = Utc::now();
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;

        let _: String = redis::cmd("XADD")
            .arg(&self.stream_key)
            .arg("*")
            .arg("seq")
            .arg(seq.to_string())
            .arg("correlation_id")
            .arg(correlation_id)
            .arg("event_type")
            .arg(event_type)
            .arg("payload_json")
            .arg(payload_json)
            .arg("prev_hash")
            .arg(&prev_hash)
            .arg("entry_hash")
            .arg(&entry_hash)
            .arg("timestamp")
            .arg(timestamp.to_rfc3339())
            .query_async(&mut conn)
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;

        // Advance sequence & hash tail ONLY after XADD succeeds.
        guard.0 = seq;
        guard.1 = entry_hash.clone();

        Ok(AuditEvent {
            seq,
            correlation_id: correlation_id.to_string(),
            event_type: event_type.to_string(),
            payload_json: payload_json.to_string(),
            prev_hash,
            entry_hash,
            timestamp,
        })
    }

    pub async fn snapshot(&self) -> Result<Vec<AuditEvent>, LedgerError> {
        let mut conn = self
            .client
            .get_multiplexed_async_connection()
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;
        let reply: redis::streams::StreamRangeReply = redis::cmd("XRANGE")
            .arg(&self.stream_key)
            .arg("-")
            .arg("+")
            .query_async(&mut conn)
            .await
            .map_err(|e| LedgerError::Audit(e.to_string()))?;

        let mut events = Vec::with_capacity(reply.ids.len());
        for entry in reply.ids {
            let seq: u64 = entry
                .get::<String>("seq")
                .ok_or_else(|| LedgerError::Audit("missing 'seq' field in stream event".into()))?
                .parse()
                .map_err(|e| LedgerError::Audit(format!("invalid 'seq' in stream event: {e}")))?;
            let timestamp_text: String = entry
                .get("timestamp")
                .ok_or_else(|| LedgerError::Audit("missing 'timestamp' field in stream event".into()))?;
            let timestamp = DateTime::parse_from_rfc3339(&timestamp_text)
                .map_err(|e| LedgerError::Audit(format!("invalid audit timestamp: {e}")))?
                .with_timezone(&Utc);
            events.push(AuditEvent {
                seq,
                correlation_id: entry
                    .get("correlation_id")
                    .ok_or_else(|| LedgerError::Audit("missing 'correlation_id' in stream event".into()))?,
                event_type: entry
                    .get("event_type")
                    .ok_or_else(|| LedgerError::Audit("missing 'event_type' in stream event".into()))?,
                payload_json: entry
                    .get("payload_json")
                    .ok_or_else(|| LedgerError::Audit("missing 'payload_json' in stream event".into()))?,
                prev_hash: entry
                    .get("prev_hash")
                    .ok_or_else(|| LedgerError::Audit("missing 'prev_hash' in stream event".into()))?,
                entry_hash: entry
                    .get("entry_hash")
                    .ok_or_else(|| LedgerError::Audit("missing 'entry_hash' in stream event".into()))?,
                timestamp,
            });
        }
        Ok(events)
    }
}

pub struct PostgresAuditOutbox {
    pool: PgPool,
}

impl PostgresAuditOutbox {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn pending_count(&self) -> Result<i64, LedgerError> {
        let row = sqlx::query(
            "SELECT COUNT(*)::BIGINT AS pending FROM audit_outbox WHERE delivered_at IS NULL",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(row.get("pending"))
    }

    /// Publishes at most one pending outbox row per call.
    /// Acquires a stream-scoped PostgreSQL advisory lock so concurrent replicas cannot
    /// race out-of-order on the same Redis audit stream, and commits only after `XADD` succeeds.
    pub async fn deliver_one(&self, redis: &RedisAuditBus) -> Result<bool, LedgerError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 77))")
            .bind(redis.stream_key())
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        let row = sqlx::query(
            "SELECT outbox_id, correlation_id, event_type, payload_json FROM audit_outbox WHERE delivered_at IS NULL ORDER BY outbox_id LIMIT 1 FOR UPDATE",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        let Some(row) = row else {
            tx.commit()
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
            return Ok(false);
        };

        let outbox_id: i64 = row.get("outbox_id");
        let correlation_id: String = row.get("correlation_id");
        let event_type: String = row.get("event_type");
        let payload_json: String = row.get("payload_json");

        redis.recover_from_stream().await?;
        redis
            .append(&correlation_id, &event_type, &payload_json)
            .await?;

        sqlx::query("UPDATE audit_outbox SET delivered_at = NOW() WHERE outbox_id = $1")
            .bind(outbox_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        Ok(true)
    }

    /// Publishes up to `max_rows` pending outbox rows in strict order.
    pub async fn deliver_batch(
        &self,
        redis: &RedisAuditBus,
        max_rows: usize,
    ) -> Result<usize, LedgerError> {
        let mut delivered = 0usize;
        for _ in 0..max_rows {
            if !self.deliver_one(redis).await? {
                break;
            }
            delivered += 1;
        }
        Ok(delivered)
    }
}

/// Spawns a background Tokio worker that drains pending `audit_outbox` rows into `redis`
/// on each `poll_interval` tick until `shutdown_rx` is signaled or dropped.
pub fn spawn_background_relay(
    outbox: Arc<PostgresAuditOutbox>,
    redis: Arc<RedisAuditBus>,
    poll_interval: std::time::Duration,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    while let Ok(64) = outbox.deliver_batch(&redis, 64).await {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        }
    })
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_ledger_enforces_conservation_non_negativity_and_idempotency() {
        let ledger = InMemoryLedger::new();
        ledger
            .create_account("sys_omnibus_btc", "SYN_BTC", AccountKind::SystemOmnibus)
            .unwrap();
        ledger
            .create_account("user_alice", "SYN_BTC", AccountKind::UserLiability)
            .unwrap();
        ledger
            .create_account("user_bob", "SYN_BTC", AccountKind::UserLiability)
            .unwrap();

        // Deposit 1000 to Alice
        let dep = ledger
            .post_entry(
                "idem-dep-1",
                "corr-1",
                "synthetic deposit",
                vec![
                    Posting {
                        account_id: "sys_omnibus_btc".into(),
                        amount_atomic: -1000,
                    },
                    Posting {
                        account_id: "user_alice".into(),
                        amount_atomic: 1000,
                    },
                ],
            )
            .unwrap();

        // Replay with identical idempotency key is a no-op returning same entry_id
        let dep_replay = ledger
            .post_entry(
                "idem-dep-1",
                "corr-1",
                "synthetic deposit",
                vec![
                    Posting {
                        account_id: "sys_omnibus_btc".into(),
                        amount_atomic: -1000,
                    },
                    Posting {
                        account_id: "user_alice".into(),
                        amount_atomic: 1000,
                    },
                ],
            )
            .unwrap();
        assert_eq!(dep.entry_id, dep_replay.entry_id);
        assert_eq!(ledger.get_balance("user_alice").unwrap(), 1000);

        // Overdraft rejected
        let overdraft = ledger.post_entry(
            "idem-od-1",
            "corr-2",
            "overdraft attempt",
            vec![
                Posting {
                    account_id: "user_alice".into(),
                    amount_atomic: -1500,
                },
                Posting {
                    account_id: "user_bob".into(),
                    amount_atomic: 1500,
                },
            ],
        );
        assert!(matches!(overdraft, Err(LedgerError::InsufficientBalance { .. })));

        // Unbalanced entry rejected
        let unbalanced = ledger.post_entry(
            "idem-unbal-1",
            "corr-3",
            "unbalanced",
            vec![
                Posting {
                    account_id: "user_alice".into(),
                    amount_atomic: -100,
                },
                Posting {
                    account_id: "user_bob".into(),
                    amount_atomic: 99,
                },
            ],
        );
        assert!(matches!(unbalanced, Err(LedgerError::UnbalancedEntry(-1))));

        let report = ledger.verify_invariants();
        assert!(report.is_green(), "ledger invariants failed: {:?}", report);
    }

    #[test]
    fn audit_chain_detects_tampering() {
        let bus = InMemoryAuditBus::new();
        bus.append("corr-1", "DEPOSIT", r#"{"amount":1000}"#);
        bus.append("corr-2", "WITHDRAW_APPROVED", r#"{"intent":"w-1"}"#);
        assert!(bus.verify_chain());

        let mut tampered = bus.snapshot();
        tampered[0].payload_json = r#"{"amount":999999}"#.to_string();
        assert!(!verify_audit_chain(&tampered));
    }

    #[test]
    fn ledger_rejects_postings_outside_canonical_i64_range() {
        let ledger = InMemoryLedger::new();
        ledger
            .create_account("a_omni", "SYN_BTC", AccountKind::SystemOmnibus)
            .unwrap();
        ledger
            .create_account("b_omni", "SYN_BTC", AccountKind::SystemOmnibus)
            .unwrap();

        let result = ledger.post_entry(
            "outside-i64",
            "c1",
            "reject out-of-contract posting",
            vec![
                Posting {
                    account_id: "a_omni".into(),
                    amount_atomic: i128::from(i64::MAX) + 1,
                },
                Posting {
                    account_id: "b_omni".into(),
                    amount_atomic: -(i128::from(i64::MAX) + 1),
                },
            ],
        );

        assert!(matches!(result, Err(LedgerError::InvalidPostings)));
        assert!(ledger.verify_invariants().conservation_holds);
    }

    #[tokio::test]
    #[ignore = "requires live Docker Compose PostgreSQL and Redis (DATABASE_URL, REDIS_URL)"]
    async fn live_postgres_and_redis_integration() {
        let db_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab".into());
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:63799/0".into());

        let pool = PgPool::connect(&db_url).await.unwrap();
        let pg = PostgresLedger::new(pool);
        pg.run_migrations().await.unwrap();

        let suffix = Uuid::new_v4().simple().to_string();
        let omni = format!("sys_omni_{suffix}");
        let alice = format!("user_alice_{suffix}");
        pg.create_account(&omni, "SYN_BTC", AccountKind::SystemOmnibus)
            .await
            .unwrap();
        pg.create_account(&alice, "SYN_BTC", AccountKind::UserLiability)
            .await
            .unwrap();

        pg.post_entry(
            &format!("idem-{suffix}"),
            &format!("corr-{suffix}"),
            "live pg synthetic deposit",
            vec![
                Posting {
                    account_id: omni,
                    amount_atomic: -5000,
                },
                Posting {
                    account_id: alice,
                    amount_atomic: 5000,
                },
            ],
        )
        .await
        .unwrap();

        let inv = pg.verify_invariants().await.unwrap();
        assert!(inv.is_green(), "PostgreSQL invariants failed: {:?}", inv);

        let rbus = RedisAuditBus::new(&redis_url, "gcex:audit").unwrap();
        let ev = rbus
            .append(&format!("corr-{suffix}"), "PG_DEPOSIT", r#"{"amount":5000}"#)
            .await
            .unwrap();
        assert_eq!(ev.seq, 1);
    }
}
