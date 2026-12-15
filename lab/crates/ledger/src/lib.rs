//! GC-EXCHANGE Double-Entry Ledger & Tamper-Evident Audit Bus (`GCEX-05`, `GCEX-10`).
//!
//! Uses integer atomic units (`i128`, zero floating point) and provides:
//! - `InMemoryLedger` for fast, deterministic `proptest` and unit verification.
//! - `PostgresLedger` (`sqlx`) with deterministic `ORDER BY account_id FOR UPDATE` row locking.
//! - `InMemoryAuditBus` and `RedisAuditBus` (`redis-rs` Streams) with SHA-256 hash-chaining.

#![allow(unexpected_cfgs)]

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use thiserror::Error;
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
    if postings.len() < 2 || postings.iter().any(|p| p.amount_atomic == 0) {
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
        let total_balance_sum: i128 = guard.accounts.values().map(|a| a.balance_atomic).sum();
        let total_postings_sum: i128 = guard
            .entries
            .iter()
            .flat_map(|e| e.postings.iter())
            .map(|p| p.amount_atomic)
            .sum();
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
            conservation_holds: total_balance_sum == 0 && total_postings_sum == 0,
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

    /// Executes an atomic double-entry posting with deterministic `ORDER BY account_id FOR UPDATE` locking.
    pub async fn post_entry(
        &self,
        idempotency_key: &str,
        correlation_id: &str,
        description: &str,
        postings: Vec<Posting>,
    ) -> Result<JournalEntry, LedgerError> {
        validate_postings_shape(&postings)?;
        let payload_hash = compute_postings_hash(&postings);

        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        // Check idempotency key inside the transaction.
        if let Some(row) = sqlx::query(
            "SELECT entry_id, payload_hash, created_at FROM journal_entries WHERE idempotency_key = $1",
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
            let created_at: DateTime<Utc> = row.get("created_at");
            tx.commit()
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
            return Ok(JournalEntry {
                entry_id,
                idempotency_key: idempotency_key.to_string(),
                correlation_id: correlation_id.to_string(),
                description: description.to_string(),
                postings,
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

        sqlx::query(
            "INSERT INTO journal_entries (entry_id, idempotency_key, correlation_id, description, payload_hash, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(entry_id)
        .bind(idempotency_key)
        .bind(correlation_id)
        .bind(description)
        .bind(&payload_hash)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO idempotency_keys (idempotency_key, entry_id, payload_hash, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(idempotency_key)
        .bind(entry_id)
        .bind(&payload_hash)
        .bind(created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| LedgerError::Database(e.to_string()))?;

        for p in &postings {
            let amt = i64::try_from(p.amount_atomic).map_err(|_| LedgerError::Overflow)?;
            sqlx::query(
                "INSERT INTO postings (entry_id, account_id, amount_atomic) VALUES ($1, $2, $3)",
            )
            .bind(entry_id)
            .bind(&p.account_id)
            .bind(amt)
            .execute(&mut *tx)
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;
        }

        for (acct_id, delta) in deltas {
            sqlx::query("UPDATE accounts SET balance_atomic = balance_atomic + $1 WHERE account_id = $2")
                .bind(delta)
                .bind(&acct_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| LedgerError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| LedgerError::Database(e.to_string()))?;

        Ok(JournalEntry {
            entry_id,
            idempotency_key: idempotency_key.to_string(),
            correlation_id: correlation_id.to_string(),
            description: description.to_string(),
            postings,
            created_at,
        })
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
    state: Arc<Mutex<(u64, String)>>,
}

impl RedisAuditBus {
    pub fn new(redis_url: &str, stream_key: impl Into<String>) -> Result<Self, LedgerError> {
        let client = redis::Client::open(redis_url).map_err(|e| LedgerError::Audit(e.to_string()))?;
        Ok(Self {
            client,
            stream_key: stream_key.into(),
            state: Arc::new(Mutex::new((0, GENESIS_HASH.to_string()))),
        })
    }

    pub async fn append(
        &self,
        correlation_id: &str,
        event_type: &str,
        payload_json: &str,
    ) -> Result<AuditEvent, LedgerError> {
        let (seq, prev_hash, entry_hash) = {
            let mut guard = self.state.lock().expect("redis audit mutex poisoned");
            let next_seq = guard.0 + 1;
            let prev = guard.1.clone();
            let hash = compute_audit_hash(next_seq, correlation_id, event_type, payload_json, &prev);
            guard.0 = next_seq;
            guard.1 = hash.clone();
            (next_seq, prev, hash)
        };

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
