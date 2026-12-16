//! Synthetic Blockchain & Shallow Reorg Deposit Finality Engine (`H-008`).
//!
//! Tracks synthetic blocks and deposits across shallow chain reorganizations (depth 1..=6),
//! ensuring:
//! - Unfinalized orphaned deposits transition cleanly to `DepositState::QuarantinedOnReorg`.
//! - Finalized deposits credit `InMemoryLedger` exactly once using deterministic idempotency keys.
//! - Duplicate notifications of `(txid, vout, block_hash)` or already-finalized `(txid, vout)`
//!   are idempotent no-ops counted in `duplicate_credits_prevented`.
//! - Reorgs attempting to rewrite finalized history are rejected with `ChainError::DeepReorgRejected`.
//! - Ledger conservation, user non-negativity, and the SHA-256 audit chain hold at all times.

use std::collections::{HashMap, HashSet};

use ledger::{AccountKind, InMemoryAuditBus, InMemoryLedger, LedgerError, Posting};
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// A synthetic on-chain deposit output event observed in a block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositEvent {
    pub txid: String,
    pub vout: u32,
    pub account_id: String,
    pub asset: String,
    pub amount_atomic: i128,
}

/// A synthetic block containing zero or more deposit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyntheticBlock {
    pub height: u64,
    pub hash: String,
    pub parent_hash: String,
    pub deposits: Vec<DepositEvent>,
}

/// Lifecycle state of a tracked deposit `(txid, vout, block_hash)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepositState {
    PendingConfirmation,
    Finalized,
    QuarantinedOnReorg,
}

/// Detailed record for a tracked deposit keyed by `(txid, vout, block_hash)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepositRecord {
    pub event: DepositEvent,
    pub block_height: u64,
    pub block_hash: String,
    pub state: DepositState,
}

/// Errors returned by [`FinalityTracker`].
#[derive(Debug, Error)]
pub enum ChainError {
    #[error("invalid finality configuration: {0}")]
    InvalidConfiguration(String),

    #[error("fork chain must contain at least one block")]
    EmptyForkChain,

    #[error("invalid block height: expected {expected}, got {got}")]
    InvalidBlockHeight { expected: u64, got: u64 },

    #[error("block height overflow")]
    HeightOverflow,

    #[error("parent hash mismatch: expected '{expected}', got '{got}'")]
    ParentHashMismatch { expected: String, got: String },

    #[error("fork attachment point not found for height {height} and parent '{parent_hash}'")]
    ForkPointNotFound { height: u64, parent_hash: String },

    #[error("deep reorg rejected: depth {depth} reaches finalized height {finalized_height}")]
    DeepReorgRejected { depth: u64, finalized_height: u64 },

    #[error("duplicate or conflicting block hash '{0}'")]
    ConflictingBlockHash(String),

    #[error("invalid deposit amount {amount} for {txid}:{vout}; must be positive")]
    InvalidDepositAmount {
        txid: String,
        vout: u32,
        amount: i128,
    },

    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),
}

/// Summary exported for `evidence-reporter` and deterministic verification suites.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainFinalitySummary {
    pub seed: u64,
    pub blocks_simulated: usize,
    pub reorgs_simulated: usize,
    pub deposits_finalized: usize,
    pub deposits_quarantined_or_reversed: usize,
    pub duplicate_credits_prevented: usize,
    pub ledger_conservation_holds: bool,
    pub audit_chain_valid: bool,
}

impl ChainFinalitySummary {
    /// Returns `true` iff conservation holds, audit chain is valid, and all exercised
    /// finality, quarantine/reorg, and duplicate-prevention paths were triggered.
    pub fn is_green(&self) -> bool {
        self.ledger_conservation_holds
            && self.audit_chain_valid
            && self.deposits_finalized > 0
            && self.deposits_quarantined_or_reversed > 0
            && self.duplicate_credits_prevented > 0
    }
}

type DepositKey = (String, u32, String);
type TxOutKey = (String, u32);

/// Deterministic chain finality & shallow reorg tracker backed by `InMemoryLedger` and `InMemoryAuditBus`.
pub struct FinalityTracker {
    finality_confirmations: u64,
    canonical_chain: Vec<SyntheticBlock>,
    finalized_height: Option<u64>,
    records: HashMap<DepositKey, DepositRecord>,
    finalized_txouts: HashMap<TxOutKey, String>,
    seen_block_hashes: HashSet<String>,
    blocks_simulated: usize,
    reorgs_simulated: usize,
    duplicate_credits_prevented: usize,
    ledger: InMemoryLedger,
    audit: InMemoryAuditBus,
}

impl FinalityTracker {
    /// Creates a new tracker requiring `finality_confirmations >= 1`.
    pub fn new(
        finality_confirmations: u64,
        ledger: InMemoryLedger,
        audit: InMemoryAuditBus,
    ) -> Result<Self, ChainError> {
        if finality_confirmations == 0 {
            return Err(ChainError::InvalidConfiguration(
                "finality_confirmations must be >= 1".to_string(),
            ));
        }
        Ok(Self {
            finality_confirmations,
            canonical_chain: Vec::new(),
            finalized_height: None,
            records: HashMap::new(),
            finalized_txouts: HashMap::new(),
            seen_block_hashes: HashSet::new(),
            blocks_simulated: 0,
            reorgs_simulated: 0,
            duplicate_credits_prevented: 0,
            ledger,
            audit,
        })
    }

    pub fn finality_confirmations(&self) -> u64 {
        self.finality_confirmations
    }

    pub fn canonical_chain(&self) -> &[SyntheticBlock] {
        &self.canonical_chain
    }

    pub fn tip_height(&self) -> Option<u64> {
        self.canonical_chain.last().map(|b| b.height)
    }

    pub fn finalized_height(&self) -> Option<u64> {
        self.finalized_height
    }

    pub fn duplicate_credits_prevented(&self) -> usize {
        self.duplicate_credits_prevented
    }

    pub fn blocks_simulated(&self) -> usize {
        self.blocks_simulated
    }

    pub fn reorgs_simulated(&self) -> usize {
        self.reorgs_simulated
    }

    pub fn deposit_state(&self, txid: &str, vout: u32, block_hash: &str) -> Option<DepositState> {
        self.records
            .get(&(txid.to_string(), vout, block_hash.to_string()))
            .map(|r| r.state)
    }

    pub fn ledger(&self) -> &InMemoryLedger {
        &self.ledger
    }

    pub fn audit(&self) -> &InMemoryAuditBus {
        &self.audit
    }

    /// Applies a single block onto the canonical chain.
    ///
    /// Re-notifying an already-present canonical block with identical `(height, hash, parent_hash)`
    /// is treated as an idempotent duplicate notification.
    pub fn apply_block(&mut self, block: SyntheticBlock) -> Result<(), ChainError> {
        Self::validate_block_deposits(&block)?;

        // Idempotent duplicate block notification check.
        if let Some(existing) = self
            .canonical_chain
            .iter()
            .find(|b| b.height == block.height && b.hash == block.hash)
        {
            if existing.parent_hash != block.parent_hash {
                return Err(ChainError::ConflictingBlockHash(block.hash));
            }
            for dep in &block.deposits {
                self.duplicate_credits_prevented += 1;
                self.audit.append(
                    format!("dup:{}:{}:{}", block.height, block.hash, dep.txid),
                    "DEPOSIT_DUPLICATE_IGNORED",
                    serde_json::json!({
                        "txid": dep.txid,
                        "vout": dep.vout,
                        "block_hash": block.hash,
                        "reason": "duplicate_block_notification",
                    })
                    .to_string(),
                );
            }
            return Ok(());
        }

        if self.seen_block_hashes.contains(&block.hash) {
            return Err(ChainError::ConflictingBlockHash(block.hash));
        }

        if let Some(tip) = self.canonical_chain.last() {
            let expected_height = tip.height.checked_add(1).ok_or(ChainError::HeightOverflow)?;
            if block.height != expected_height {
                return Err(ChainError::InvalidBlockHeight {
                    expected: expected_height,
                    got: block.height,
                });
            }
            if block.parent_hash != tip.hash {
                return Err(ChainError::ParentHashMismatch {
                    expected: tip.hash.clone(),
                    got: block.parent_hash,
                });
            }
        }

        self.ingest_canonical_block(block)?;
        self.advance_finality()?;
        Ok(())
    }

    /// Applies a shallow fork suffix replacing unfinalized canonical blocks.
    ///
    /// Rejects any reorg that would orphan a finalized block or exceed `finality_confirmations`.
    pub fn apply_fork_chain(&mut self, fork_blocks: Vec<SyntheticBlock>) -> Result<(), ChainError> {
        if fork_blocks.is_empty() {
            return Err(ChainError::EmptyForkChain);
        }

        // Validate internal contiguity and deposit positivity of fork blocks before mutating state.
        for (idx, blk) in fork_blocks.iter().enumerate() {
            Self::validate_block_deposits(blk)?;
            if self.seen_block_hashes.contains(&blk.hash) {
                return Err(ChainError::ConflictingBlockHash(blk.hash.clone()));
            }
            if idx > 0 {
                let prev = &fork_blocks[idx - 1];
                let expected_height = prev.height.checked_add(1).ok_or(ChainError::HeightOverflow)?;
                if blk.height != expected_height {
                    return Err(ChainError::InvalidBlockHeight {
                        expected: expected_height,
                        got: blk.height,
                    });
                }
                if blk.parent_hash != prev.hash {
                    return Err(ChainError::ParentHashMismatch {
                        expected: prev.hash.clone(),
                        got: blk.parent_hash.clone(),
                    });
                }
            }
        }

        // Check for duplicate block hashes inside fork_blocks itself.
        let mut fork_hashes = HashSet::with_capacity(fork_blocks.len());
        for blk in &fork_blocks {
            if !fork_hashes.insert(&blk.hash) {
                return Err(ChainError::ConflictingBlockHash(blk.hash.clone()));
            }
        }

        let first = &fork_blocks[0];

        if self.canonical_chain.is_empty() {
            for blk in fork_blocks {
                self.ingest_canonical_block(blk)?;
            }
            self.advance_finality()?;
            return Ok(());
        }

        // Determine split index in `canonical_chain`: all blocks at `split_idx..` are orphaned.
        let split_idx = if first.height == self.canonical_chain[0].height
            && first.parent_hash == self.canonical_chain[0].parent_hash
        {
            0
        } else if let Some(anchor_idx) = self
            .canonical_chain
            .iter()
            .position(|b| b.height.checked_add(1) == Some(first.height) && b.hash == first.parent_hash)
        {
            anchor_idx + 1
        } else {
            if let Some(fh) = self.finalized_height {
                if first.height <= fh.saturating_add(1) {
                    return Err(ChainError::DeepReorgRejected {
                        depth: self
                            .canonical_chain
                            .last()
                            .map(|t| t.height.saturating_sub(first.height).saturating_add(1))
                            .unwrap_or(0),
                        finalized_height: fh,
                    });
                }
            }
            return Err(ChainError::ForkPointNotFound {
                height: first.height,
                parent_hash: first.parent_hash.clone(),
            });
        };

        let orphaned_count = self.canonical_chain.len().saturating_sub(split_idx) as u64;
        if let Some(fh) = self.finalized_height {
            if split_idx < self.canonical_chain.len()
                && self.canonical_chain[split_idx].height <= fh
            {
                return Err(ChainError::DeepReorgRejected {
                    depth: orphaned_count,
                    finalized_height: fh,
                });
            }
        }
        if orphaned_count > self.finality_confirmations {
            return Err(ChainError::DeepReorgRejected {
                depth: orphaned_count,
                finalized_height: self.finalized_height.unwrap_or(0),
            });
        }

        // Orphan unfinalized suffix and quarantine all pending deposits in orphaned blocks
        // (including deposits registered directly via `notify_deposit`).
        let orphaned: Vec<SyntheticBlock> = self.canonical_chain.drain(split_idx..).collect();
        let orphaned_hashes: HashSet<&str> = orphaned.iter().map(|b| b.hash.as_str()).collect();
        let orphaned_heights: HashMap<&str, u64> = orphaned
            .iter()
            .map(|b| (b.hash.as_str(), b.height))
            .collect();
        let mut quarantined_in_reorg = 0usize;

        let mut keys_to_quarantine: Vec<DepositKey> = self
            .records
            .iter()
            .filter(|(_, rec)| {
                rec.state == DepositState::PendingConfirmation
                    && orphaned_hashes.contains(rec.block_hash.as_str())
            })
            .map(|(k, _)| k.clone())
            .collect();
        keys_to_quarantine.sort();

        for key in keys_to_quarantine {
            if let Some(rec) = self.records.get_mut(&key) {
                rec.state = DepositState::QuarantinedOnReorg;
                quarantined_in_reorg += 1;
                let orphaned_height = orphaned_heights
                    .get(rec.block_hash.as_str())
                    .copied()
                    .unwrap_or(rec.block_height);
                self.audit.append(
                    format!(
                        "reorg:{}:{}:{}",
                        orphaned_height, rec.block_hash, rec.event.txid
                    ),
                    "DEPOSIT_QUARANTINED_ON_REORG",
                    serde_json::json!({
                        "txid": rec.event.txid,
                        "vout": rec.event.vout,
                        "orphaned_block_height": orphaned_height,
                        "orphaned_block_hash": rec.block_hash,
                        "account_id": rec.event.account_id,
                        "asset": rec.event.asset,
                        "amount_atomic": rec.event.amount_atomic,
                    })
                    .to_string(),
                );
            }
        }

        if !orphaned.is_empty() {
            self.reorgs_simulated += 1;
            let new_tip = fork_blocks.last().expect("non-empty fork_blocks");
            let old_tip = orphaned.last().expect("non-empty orphaned");
            self.audit.append(
                format!("reorg-tip:{}", new_tip.hash),
                "CHAIN_REORG_APPLIED",
                serde_json::json!({
                    "old_tip_height": old_tip.height,
                    "old_tip_hash": old_tip.hash,
                    "new_tip_height": new_tip.height,
                    "new_tip_hash": new_tip.hash,
                    "depth": orphaned.len(),
                    "quarantined_deposits": quarantined_in_reorg,
                })
                .to_string(),
            );
        }

        for blk in fork_blocks {
            self.ingest_canonical_block(blk)?;
        }
        self.advance_finality()?;
        Ok(())
    }

    /// Alias for [`Self::apply_fork_chain`].
    pub fn reorg_to_tip(&mut self, fork_blocks: Vec<SyntheticBlock>) -> Result<(), ChainError> {
        self.apply_fork_chain(fork_blocks)
    }

    /// Handles an explicit deposit notification against a block already in the canonical chain.
    ///
    /// Duplicate notifications of an already-recorded `(txid, vout, block_hash)` or an
    /// already-finalized `(txid, vout)` are idempotent no-ops tracked in `duplicate_credits_prevented`.
    pub fn notify_deposit(
        &mut self,
        block_height: u64,
        block_hash: &str,
        deposit: DepositEvent,
    ) -> Result<DepositState, ChainError> {
        if deposit.amount_atomic <= 0 {
            return Err(ChainError::InvalidDepositAmount {
                txid: deposit.txid,
                vout: deposit.vout,
                amount: deposit.amount_atomic,
            });
        }

        let key = (
            deposit.txid.clone(),
            deposit.vout,
            block_hash.to_string(),
        );
        if let Some(existing) = self.records.get(&key) {
            self.duplicate_credits_prevented += 1;
            self.audit.append(
                format!("dup:{}:{}:{}", block_height, block_hash, deposit.txid),
                "DEPOSIT_DUPLICATE_IGNORED",
                serde_json::json!({
                    "txid": deposit.txid,
                    "vout": deposit.vout,
                    "block_hash": block_hash,
                    "reason": "duplicate_deposit_key",
                })
                .to_string(),
            );
            return Ok(existing.state);
        }

        let txout_key = (deposit.txid.clone(), deposit.vout);
        if let Some(final_hash) = self.finalized_txouts.get(&txout_key) {
            self.duplicate_credits_prevented += 1;
            self.audit.append(
                format!("dup:{}:{}:{}", block_height, block_hash, deposit.txid),
                "DEPOSIT_DUPLICATE_IGNORED",
                serde_json::json!({
                    "txid": deposit.txid,
                    "vout": deposit.vout,
                    "block_hash": block_hash,
                    "already_finalized_in": final_hash,
                    "reason": "already_finalized_txout",
                })
                .to_string(),
            );
            return Ok(DepositState::Finalized);
        }

        if !self
            .canonical_chain
            .iter()
            .any(|b| b.height == block_height && b.hash == block_hash)
        {
            return Err(ChainError::ForkPointNotFound {
                height: block_height,
                parent_hash: block_hash.to_string(),
            });
        }

        self.records.insert(
            key.clone(),
            DepositRecord {
                event: deposit,
                block_height,
                block_hash: block_hash.to_string(),
                state: DepositState::PendingConfirmation,
            },
        );
        self.advance_finality()?;
        Ok(self
            .records
            .get(&key)
            .map(|r| r.state)
            .unwrap_or(DepositState::PendingConfirmation))
    }

    /// Returns a [`ChainFinalitySummary`] snapshot for the current tracker state.
    pub fn summary(&self, seed: u64) -> ChainFinalitySummary {
        let deposits_finalized = self
            .records
            .values()
            .filter(|r| r.state == DepositState::Finalized)
            .count();
        let deposits_quarantined_or_reversed = self
            .records
            .values()
            .filter(|r| r.state == DepositState::QuarantinedOnReorg)
            .count();
        let ledger_report = self.ledger.verify_invariants();
        ChainFinalitySummary {
            seed,
            blocks_simulated: self.blocks_simulated,
            reorgs_simulated: self.reorgs_simulated,
            deposits_finalized,
            deposits_quarantined_or_reversed,
            duplicate_credits_prevented: self.duplicate_credits_prevented,
            ledger_conservation_holds: ledger_report.is_green(),
            audit_chain_valid: self.audit.verify_chain(),
        }
    }

    fn validate_block_deposits(block: &SyntheticBlock) -> Result<(), ChainError> {
        for dep in &block.deposits {
            if dep.amount_atomic <= 0 {
                return Err(ChainError::InvalidDepositAmount {
                    txid: dep.txid.clone(),
                    vout: dep.vout,
                    amount: dep.amount_atomic,
                });
            }
        }
        Ok(())
    }

    fn ingest_canonical_block(&mut self, block: SyntheticBlock) -> Result<(), ChainError> {
        self.seen_block_hashes.insert(block.hash.clone());
        self.blocks_simulated += 1;

        for dep in &block.deposits {
            let key = (dep.txid.clone(), dep.vout, block.hash.clone());
            if self.records.contains_key(&key) {
                self.duplicate_credits_prevented += 1;
                self.audit.append(
                    format!("dup:{}:{}:{}", block.height, block.hash, dep.txid),
                    "DEPOSIT_DUPLICATE_IGNORED",
                    serde_json::json!({
                        "txid": dep.txid,
                        "vout": dep.vout,
                        "block_hash": block.hash,
                        "reason": "duplicate_in_block",
                    })
                    .to_string(),
                );
                continue;
            }

            let txout_key = (dep.txid.clone(), dep.vout);
            if let Some(final_hash) = self.finalized_txouts.get(&txout_key) {
                self.duplicate_credits_prevented += 1;
                self.audit.append(
                    format!("dup:{}:{}:{}", block.height, block.hash, dep.txid),
                    "DEPOSIT_DUPLICATE_IGNORED",
                    serde_json::json!({
                        "txid": dep.txid,
                        "vout": dep.vout,
                        "block_hash": block.hash,
                        "already_finalized_in": final_hash,
                        "reason": "already_finalized_txout",
                    })
                    .to_string(),
                );
                continue;
            }

            self.records.insert(
                key,
                DepositRecord {
                    event: dep.clone(),
                    block_height: block.height,
                    block_hash: block.hash.clone(),
                    state: DepositState::PendingConfirmation,
                },
            );
            self.audit.append(
                format!("seen:{}:{}:{}", block.height, block.hash, dep.txid),
                "DEPOSIT_OBSERVED_PENDING",
                serde_json::json!({
                    "txid": dep.txid,
                    "vout": dep.vout,
                    "block_height": block.height,
                    "block_hash": block.hash,
                    "account_id": dep.account_id,
                    "asset": dep.asset,
                    "amount_atomic": dep.amount_atomic,
                })
                .to_string(),
            );
        }

        self.canonical_chain.push(block);
        Ok(())
    }

    fn advance_finality(&mut self) -> Result<(), ChainError> {
        let Some(tip_height) = self.canonical_chain.last().map(|b| b.height) else {
            return Ok(());
        };

        let mut to_finalize: Vec<DepositKey> = Vec::new();
        let mut new_finalized_height = self.finalized_height;
        let mut finalized_blocks: HashMap<&str, u64> = HashMap::new();

        for blk in &self.canonical_chain {
            let confirmations = tip_height.saturating_sub(blk.height).saturating_add(1);
            if confirmations >= self.finality_confirmations {
                new_finalized_height = Some(
                    new_finalized_height.map_or(blk.height, |fh| fh.max(blk.height)),
                );
                finalized_blocks.insert(blk.hash.as_str(), blk.height);
                for dep in &blk.deposits {
                    let key = (dep.txid.clone(), dep.vout, blk.hash.clone());
                    if let Some(rec) = self.records.get(&key) {
                        if rec.state == DepositState::PendingConfirmation {
                            to_finalize.push(key);
                        }
                    }
                }
            }
        }

        let mut extra_notify_keys: Vec<DepositKey> = self
            .records
            .iter()
            .filter(|(_, rec)| {
                rec.state == DepositState::PendingConfirmation
                    && finalized_blocks.get(rec.block_hash.as_str()) == Some(&rec.block_height)
            })
            .map(|(k, _)| k.clone())
            .collect();
        extra_notify_keys.sort();
        to_finalize.extend(extra_notify_keys);

        // Deduplicate keys in case a block carried identical entries.
        let mut visited = HashSet::new();
        for key in to_finalize {
            if !visited.insert(key.clone()) {
                continue;
            }
            let Some(rec) = self.records.get(&key).cloned() else {
                continue;
            };
            if rec.state != DepositState::PendingConfirmation {
                continue;
            }

            let txout_key = (rec.event.txid.clone(), rec.event.vout);
            if let Some(existing_final_hash) = self.finalized_txouts.get(&txout_key) {
                self.duplicate_credits_prevented += 1;
                self.audit.append(
                    format!(
                        "dup:{}:{}:{}",
                        rec.block_height, rec.block_hash, rec.event.txid
                    ),
                    "DEPOSIT_DUPLICATE_IGNORED",
                    serde_json::json!({
                        "txid": rec.event.txid,
                        "vout": rec.event.vout,
                        "block_hash": rec.block_hash,
                        "already_finalized_in": existing_final_hash,
                        "reason": "already_finalized_txout_at_finality",
                    })
                    .to_string(),
                );
                // Remove from pending so it won't retry on subsequent blocks.
                self.records.remove(&key);
                continue;
            }

            let idempotency_key = format!(
                "deposit:{}:{}:{}",
                rec.event.txid, rec.event.vout, rec.block_hash
            );
            let correlation_id = format!(
                "chain:{}:{}:{}",
                rec.block_height, rec.block_hash, rec.event.txid
            );
            let omnibus = format!("sys_omnibus_{}", rec.event.asset);

            let entry = self.ledger.post_entry(
                idempotency_key,
                &correlation_id,
                format!("finalized deposit {}:{}", rec.event.txid, rec.event.vout),
                vec![
                    Posting {
                        account_id: omnibus,
                        amount_atomic: -rec.event.amount_atomic,
                    },
                    Posting {
                        account_id: rec.event.account_id.clone(),
                        amount_atomic: rec.event.amount_atomic,
                    },
                ],
            )?;

            if let Some(stored) = self.records.get_mut(&key) {
                stored.state = DepositState::Finalized;
            }
            self.finalized_txouts
                .insert(txout_key, rec.block_hash.clone());

            self.audit.append(
                correlation_id,
                "DEPOSIT_FINALIZED",
                serde_json::json!({
                    "txid": rec.event.txid,
                    "vout": rec.event.vout,
                    "block_height": rec.block_height,
                    "block_hash": rec.block_hash,
                    "account_id": rec.event.account_id,
                    "asset": rec.event.asset,
                    "amount_atomic": rec.event.amount_atomic,
                    "ledger_entry_id": entry.entry_id,
                })
                .to_string(),
            );
        }

        self.finalized_height = new_finalized_height;
        Ok(())
    }
}

fn deterministic_block_hash(seed: u64, branch: &str, height: u64, seq: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"GCEX-SYN-BLOCK");
    hasher.update(seed.to_be_bytes());
    hasher.update(branch.as_bytes());
    hasher.update(height.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    hex::encode(hasher.finalize())
}

/// Runs a deterministic synthetic blockchain + shallow reorg + duplicate-notification suite
/// and returns a [`ChainFinalitySummary`] suitable for `evidence-reporter`.
pub fn run_reorg_finality_suite(seed: u64) -> ChainFinalitySummary {
    const FINALITY_CONFS: u64 = 6;
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    let ledger = InMemoryLedger::new();
    ledger
        .create_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
        .expect("omnibus created");
    let users = ["user_alpha", "user_beta", "user_gamma"];
    for u in users {
        ledger
            .create_account(u, "SYN_BTC", AccountKind::UserLiability)
            .expect("user created");
    }

    let audit = InMemoryAuditBus::new();
    let mut tracker = FinalityTracker::new(FINALITY_CONFS, ledger, audit)
        .expect("valid finality tracker config");

    let mut block_seq = 0u64;
    let mut tx_seq = 0u64;

    let next_deposit = |rng: &mut ChaCha8Rng, tx_seq: &mut u64| -> DepositEvent {
        *tx_seq += 1;
        let user = users[rng.gen_range(0..users.len())];
        let amount = rng.gen_range(10_000..=500_000) as i128;
        DepositEvent {
            txid: format!("tx-{seed}-{:04}", *tx_seq),
            vout: rng.gen_range(0..=3),
            account_id: user.to_string(),
            asset: "SYN_BTC".to_string(),
            amount_atomic: amount,
        }
    };

    // 1. Build initial canonical chain of 8 blocks (heights 1..=8), finalizing heights 1..=3.
    let mut parent_hash =
        "0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let mut finalized_sample: Option<DepositEvent> = None;

    for h in 1..=8u64 {
        block_seq += 1;
        let hash = deterministic_block_hash(seed, "main", h, block_seq);
        let dep = next_deposit(&mut rng, &mut tx_seq);
        if h == 1 {
            finalized_sample = Some(dep.clone());
        }
        let blk = SyntheticBlock {
            height: h,
            hash: hash.clone(),
            parent_hash: parent_hash.clone(),
            deposits: vec![dep],
        };
        tracker.apply_block(blk).expect("initial block applies");
        parent_hash = hash;
    }

    // Re-notify the tip block to exercise duplicate block notification prevention.
    let tip_clone = tracker
        .canonical_chain()
        .last()
        .expect("canonical chain non-empty")
        .clone();
    tracker
        .apply_block(tip_clone)
        .expect("duplicate tip block is idempotent");

    // 2. Simulate 2 shallow reorgs of depths within 1..=5 (never touching finalized height).
    for reorg_round in 1..=2u64 {
        let chain = tracker.canonical_chain().to_vec();
        let finalized_h = tracker.finalized_height().expect("heights >= 1 finalized");
        let tip_h = chain.last().expect("non-empty").height;
        let max_safe_depth = (tip_h - finalized_h).min(FINALITY_CONFS - 1);
        let depth = rng.gen_range(1..=max_safe_depth.max(1));
        let anchor_idx = chain.len() - 1 - (depth as usize);
        let anchor = &chain[anchor_idx];

        let mut fork_blocks = Vec::new();
        let mut fork_parent = anchor.hash.clone();
        // Replace `depth` blocks with `depth + 2` fork blocks so tip advances.
        for offset in 1..=(depth + 2) {
            block_seq += 1;
            let h = anchor.height + offset;
            let branch = format!("fork-{reorg_round}");
            let hash = deterministic_block_hash(seed, &branch, h, block_seq);
            let mut deposits = vec![next_deposit(&mut rng, &mut tx_seq)];
            // On the final fork block of round 1, attempt to replay the already-finalized txout.
            if reorg_round == 1 && offset == depth + 2 {
                if let Some(ref dup_dep) = finalized_sample {
                    deposits.push(dup_dep.clone());
                }
            }
            fork_blocks.push(SyntheticBlock {
                height: h,
                hash: hash.clone(),
                parent_hash: fork_parent,
                deposits,
            });
            fork_parent = hash;
        }
        tracker
            .apply_fork_chain(fork_blocks)
            .expect("shallow reorg succeeds");
    }

    // 3. Extend canonical chain by `FINALITY_CONFS` empty confirmation blocks so all
    // surviving fork deposits finalize.
    let mut cur_h = tracker.tip_height().expect("tip exists");
    let mut cur_parent = tracker
        .canonical_chain()
        .last()
        .expect("tip exists")
        .hash
        .clone();
    for _ in 0..FINALITY_CONFS {
        cur_h += 1;
        block_seq += 1;
        let hash = deterministic_block_hash(seed, "tail", cur_h, block_seq);
        tracker
            .apply_block(SyntheticBlock {
                height: cur_h,
                hash: hash.clone(),
                parent_hash: cur_parent,
                deposits: vec![],
            })
            .expect("tail block applies");
        cur_parent = hash;
    }

    tracker.summary(seed)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn setup_tracker(confirmations: u64) -> FinalityTracker {
        let ledger = InMemoryLedger::new();
        ledger
            .create_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
            .unwrap();
        ledger
            .create_account("alice", "SYN_BTC", AccountKind::UserLiability)
            .unwrap();
        ledger
            .create_account("bob", "SYN_BTC", AccountKind::UserLiability)
            .unwrap();
        let audit = InMemoryAuditBus::new();
        FinalityTracker::new(confirmations, ledger, audit).unwrap()
    }

    fn mk_dep(txid: &str, vout: u32, account_id: &str, amount_atomic: i128) -> DepositEvent {
        DepositEvent {
            txid: txid.to_string(),
            vout,
            account_id: account_id.to_string(),
            asset: "SYN_BTC".to_string(),
            amount_atomic,
        }
    }

    #[test]
    fn deposit_finalizes_at_exact_confirmation_threshold_and_is_idempotent() {
        let mut tracker = setup_tracker(3);

        tracker
            .apply_block(SyntheticBlock {
                height: 1,
                hash: "b1".into(),
                parent_hash: "genesis".into(),
                deposits: vec![mk_dep("tx1", 0, "alice", 100_000)],
            })
            .unwrap();
        assert_eq!(
            tracker.deposit_state("tx1", 0, "b1"),
            Some(DepositState::PendingConfirmation)
        );
        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 0);

        tracker
            .apply_block(SyntheticBlock {
                height: 2,
                hash: "b2".into(),
                parent_hash: "b1".into(),
                deposits: vec![],
            })
            .unwrap();
        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 0);

        // Block 3 gives block 1: 3 - 1 + 1 = 3 confirmations -> finalized!
        let b3 = SyntheticBlock {
            height: 3,
            hash: "b3".into(),
            parent_hash: "b2".into(),
            deposits: vec![],
        };
        tracker.apply_block(b3.clone()).unwrap();
        assert_eq!(
            tracker.deposit_state("tx1", 0, "b1"),
            Some(DepositState::Finalized)
        );
        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 100_000);
        assert_eq!(tracker.finalized_height(), Some(1));

        // Re-notifying tx1:0 in a later block cannot double-credit.
        tracker
            .apply_block(SyntheticBlock {
                height: 4,
                hash: "b4".into(),
                parent_hash: "b3".into(),
                deposits: vec![mk_dep("tx1", 0, "alice", 100_000)],
            })
            .unwrap();
        tracker
            .apply_block(SyntheticBlock {
                height: 5,
                hash: "b5".into(),
                parent_hash: "b4".into(),
                deposits: vec![],
            })
            .unwrap();
        tracker
            .apply_block(SyntheticBlock {
                height: 6,
                hash: "b6".into(),
                parent_hash: "b5".into(),
                deposits: vec![],
            })
            .unwrap();

        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 100_000);
        assert_eq!(tracker.duplicate_credits_prevented(), 1);

        // Direct duplicate notification against finalized block is also prevented.
        let state = tracker
            .notify_deposit(1, "b1", mk_dep("tx1", 0, "alice", 100_000))
            .unwrap();
        assert_eq!(state, DepositState::Finalized);
        assert_eq!(tracker.duplicate_credits_prevented(), 2);
        assert!(tracker.ledger().verify_invariants().is_green());
        assert!(tracker.audit().verify_chain());
    }

    #[test]
    fn shallow_reorg_quarantines_orphaned_deposits_and_rejects_deep_reorg() {
        let mut tracker = setup_tracker(4);

        // Heights 1..=5 -> height 1 and 2 finalized (5 - 2 + 1 = 4).
        // Heights 3, 4, 5 are unfinalized.
        let blocks = vec![
            SyntheticBlock {
                height: 1,
                hash: "b1".into(),
                parent_hash: "g".into(),
                deposits: vec![mk_dep("tx1", 0, "alice", 50_000)],
            },
            SyntheticBlock {
                height: 2,
                hash: "b2".into(),
                parent_hash: "b1".into(),
                deposits: vec![mk_dep("tx2", 0, "alice", 25_000)],
            },
            SyntheticBlock {
                height: 3,
                hash: "b3".into(),
                parent_hash: "b2".into(),
                deposits: vec![mk_dep("tx3-orphan", 0, "bob", 99_000)],
            },
            SyntheticBlock {
                height: 4,
                hash: "b4".into(),
                parent_hash: "b3".into(),
                deposits: vec![mk_dep("tx4-remined", 1, "bob", 10_000)],
            },
            SyntheticBlock {
                height: 5,
                hash: "b5".into(),
                parent_hash: "b4".into(),
                deposits: vec![],
            },
        ];
        for blk in blocks {
            tracker.apply_block(blk).unwrap();
        }
        assert_eq!(tracker.finalized_height(), Some(2));
        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 75_000);
        assert_eq!(tracker.ledger().get_balance("bob").unwrap(), 0);

        // Deep reorg attempting to orphan block 2 (finalized) must be rejected.
        let deep_err = tracker
            .apply_fork_chain(vec![SyntheticBlock {
                height: 2,
                hash: "f2".into(),
                parent_hash: "b1".into(),
                deposits: vec![],
            }])
            .unwrap_err();
        assert!(matches!(deep_err, ChainError::DeepReorgRejected { .. }));

        // Shallow reorg from height 2 replacing blocks 3..=5 (depth 3 <= 4).
        // tx3-orphan is dropped; tx4-remined is re-mined on the fork.
        tracker
            .reorg_to_tip(vec![
                SyntheticBlock {
                    height: 3,
                    hash: "f3".into(),
                    parent_hash: "b2".into(),
                    deposits: vec![mk_dep("tx4-remined", 1, "bob", 10_000)],
                },
                SyntheticBlock {
                    height: 4,
                    hash: "f4".into(),
                    parent_hash: "f3".into(),
                    deposits: vec![],
                },
                SyntheticBlock {
                    height: 5,
                    hash: "f5".into(),
                    parent_hash: "f4".into(),
                    deposits: vec![],
                },
                SyntheticBlock {
                    height: 6,
                    hash: "f6".into(),
                    parent_hash: "f5".into(),
                    deposits: vec![],
                },
            ])
            .unwrap();

        assert_eq!(
            tracker.deposit_state("tx3-orphan", 0, "b3"),
            Some(DepositState::QuarantinedOnReorg)
        );
        assert_eq!(
            tracker.deposit_state("tx4-remined", 1, "b4"),
            Some(DepositState::QuarantinedOnReorg)
        );
        assert_eq!(
            tracker.deposit_state("tx4-remined", 1, "f3"),
            Some(DepositState::Finalized)
        );
        assert_eq!(tracker.ledger().get_balance("alice").unwrap(), 75_000);
        assert_eq!(tracker.ledger().get_balance("bob").unwrap(), 10_000);
        assert!(tracker.ledger().verify_invariants().is_green());
        assert!(tracker.audit().verify_chain());
    }

    #[test]
    fn notify_deposit_is_quarantined_on_shallow_reorg() {
        let mut tracker = setup_tracker(3);

        tracker
            .apply_block(SyntheticBlock {
                height: 1,
                hash: "b1".into(),
                parent_hash: "genesis".into(),
                deposits: vec![],
            })
            .unwrap();
        tracker
            .apply_block(SyntheticBlock {
                height: 2,
                hash: "b2".into(),
                parent_hash: "b1".into(),
                deposits: vec![],
            })
            .unwrap();

        let state = tracker
            .notify_deposit(2, "b2", mk_dep("tx-notify", 0, "bob", 42_000))
            .unwrap();
        assert_eq!(state, DepositState::PendingConfirmation);
        assert_eq!(tracker.ledger().get_balance("bob").unwrap(), 0);

        // Shallow reorg replacing block 2 (depth 1 < 3 confirmations).
        tracker
            .apply_fork_chain(vec![
                SyntheticBlock {
                    height: 2,
                    hash: "f2".into(),
                    parent_hash: "b1".into(),
                    deposits: vec![],
                },
                SyntheticBlock {
                    height: 3,
                    hash: "f3".into(),
                    parent_hash: "f2".into(),
                    deposits: vec![],
                },
                SyntheticBlock {
                    height: 4,
                    hash: "f4".into(),
                    parent_hash: "f3".into(),
                    deposits: vec![],
                },
            ])
            .unwrap();

        assert_eq!(
            tracker.deposit_state("tx-notify", 0, "b2"),
            Some(DepositState::QuarantinedOnReorg)
        );
        assert_eq!(tracker.ledger().get_balance("bob").unwrap(), 0);
        assert!(tracker.ledger().verify_invariants().is_green());
        assert!(tracker.audit().verify_chain());
    }

    #[test]
    fn height_overflow_returns_chain_error_without_panic() {
        let mut tracker = setup_tracker(2);
        tracker
            .apply_block(SyntheticBlock {
                height: u64::MAX,
                hash: "max-blk".into(),
                parent_hash: "prev".into(),
                deposits: vec![],
            })
            .unwrap();

        let err = tracker
            .apply_block(SyntheticBlock {
                height: u64::MAX,
                hash: "next-blk".into(),
                parent_hash: "max-blk".into(),
                deposits: vec![],
            })
            .unwrap_err();
        assert!(matches!(err, ChainError::HeightOverflow));
    }

    #[test]
    fn deterministic_reorg_finality_suite_is_green() {
        let s1 = run_reorg_finality_suite(20261214);
        let s2 = run_reorg_finality_suite(20261214);
        assert_eq!(s1, s2);
        assert!(s1.is_green(), "expected green summary, got {s1:?}");
    }

    #[derive(Debug, Clone)]
    enum ChainAction {
        AppendBlock {
            user_idx: usize,
            amount: i128,
            reuse_existing_tx: Option<usize>,
        },
        DuplicateTip,
        ShallowReorg {
            depth: u64,
            extra_len: u64,
            amount: i128,
        },
        DeepReorgAttempt,
    }

    fn action_strategy() -> impl Strategy<Value = ChainAction> {
        prop_oneof![
            3 => (0usize..3, 1i128..=100_000, proptest::option::of(0usize..10))
                .prop_map(|(user_idx, amount, reuse_existing_tx)| ChainAction::AppendBlock {
                    user_idx,
                    amount,
                    reuse_existing_tx,
                }),
            1 => Just(ChainAction::DuplicateTip),
            2 => (1u64..=5, 1u64..=4, 1i128..=100_000)
                .prop_map(|(depth, extra_len, amount)| ChainAction::ShallowReorg {
                    depth,
                    extra_len,
                    amount,
                }),
            1 => Just(ChainAction::DeepReorgAttempt),
        ]
    }

    proptest! {
        #[test]
        fn proptest_reorg_and_duplicates_preserve_conservation_and_never_double_credit(
            actions in proptest::collection::vec(action_strategy(), 1..40)
        ) {
            const CONFS: u64 = 6;
            let ledger = InMemoryLedger::new();
            ledger
                .create_account("sys_omnibus_SYN_BTC", "SYN_BTC", AccountKind::SystemOmnibus)
                .unwrap();
            let users = ["u0", "u1", "u2"];
            for u in users {
                ledger.create_account(u, "SYN_BTC", AccountKind::UserLiability).unwrap();
            }
            let audit = InMemoryAuditBus::new();
            let mut tracker = FinalityTracker::new(CONFS, ledger, audit).unwrap();

            let mut seq = 0u64;
            let mut created_deposits: Vec<DepositEvent> = Vec::new();

            for act in actions {
                match act {
                    ChainAction::AppendBlock { user_idx, amount, reuse_existing_tx } => {
                        seq += 1;
                        let height = tracker.tip_height().map_or(1, |h| h + 1);
                        let parent_hash = tracker
                            .canonical_chain()
                            .last()
                            .map_or_else(|| "genesis".to_string(), |b| b.hash.clone());
                        let dep = if let Some(idx) = reuse_existing_tx {
                            if !created_deposits.is_empty() {
                                created_deposits[idx % created_deposits.len()].clone()
                            } else {
                                let d = mk_dep(&format!("tx-{seq}"), 0, users[user_idx], amount);
                                created_deposits.push(d.clone());
                                d
                            }
                        } else {
                            let d = mk_dep(&format!("tx-{seq}"), 0, users[user_idx], amount);
                            created_deposits.push(d.clone());
                            d
                        };
                        tracker.apply_block(SyntheticBlock {
                            height,
                            hash: format!("blk-{seq}"),
                            parent_hash,
                            deposits: vec![dep],
                        }).unwrap();
                    }
                    ChainAction::DuplicateTip => {
                        if let Some(tip) = tracker.canonical_chain().last().cloned() {
                            tracker.apply_block(tip).unwrap();
                        }
                    }
                    ChainAction::ShallowReorg { depth, extra_len, amount } => {
                        let chain = tracker.canonical_chain().to_vec();
                        if chain.is_empty() {
                            continue;
                        }
                        let tip_h = chain.last().unwrap().height;
                        let finalized_h = tracker.finalized_height().unwrap_or(0);
                        let unfinalized_len = tip_h.saturating_sub(finalized_h);
                        if unfinalized_len == 0 {
                            continue;
                        }
                        let safe_depth = depth.min(unfinalized_len).min(CONFS - 1);
                        if safe_depth == 0 || (safe_depth as usize) >= chain.len() {
                            continue;
                        }
                        let anchor_idx = chain.len() - 1 - (safe_depth as usize);
                        let anchor = &chain[anchor_idx];
                        let mut fork = Vec::new();
                        let mut parent = anchor.hash.clone();
                        for i in 1..=(safe_depth + extra_len) {
                            seq += 1;
                            let h = anchor.height + i;
                            let hash = format!("fork-{seq}");
                            let d = mk_dep(&format!("tx-{seq}"), 0, users[(seq as usize) % 3], amount);
                            created_deposits.push(d.clone());
                            fork.push(SyntheticBlock {
                                height: h,
                                hash: hash.clone(),
                                parent_hash: parent,
                                deposits: vec![d],
                            });
                            parent = hash;
                        }
                        tracker.apply_fork_chain(fork).unwrap();
                    }
                    ChainAction::DeepReorgAttempt => {
                        if let Some(fh) = tracker.finalized_height() {
                            let chain = tracker.canonical_chain();
                            if let Some(idx) = chain.iter().position(|b| b.height == fh) {
                                seq += 1;
                                let parent = if idx == 0 {
                                    chain[0].parent_hash.clone()
                                } else {
                                    chain[idx - 1].hash.clone()
                                };
                                let res = tracker.apply_fork_chain(vec![SyntheticBlock {
                                    height: fh,
                                    hash: format!("deep-{seq}"),
                                    parent_hash: parent,
                                    deposits: vec![],
                                }]);
                                prop_assert!(
                                    matches!(res, Err(ChainError::DeepReorgRejected { .. })),
                                    "expected DeepReorgRejected, got {res:?}"
                                );
                            }
                        }
                    }
                }

                // Invariants must hold after EVERY step.
                let inv = tracker.ledger().verify_invariants();
                prop_assert!(inv.is_green());
                prop_assert!(tracker.audit().verify_chain());
            }

            // Sum of user balances must equal sum of unique finalized txout amounts (no double credit).
            let user_sum: i128 = users
                .iter()
                .map(|u| tracker.ledger().get_balance(u).unwrap())
                .sum();
            let omnibus_bal = tracker.ledger().get_balance("sys_omnibus_SYN_BTC").unwrap();
            prop_assert_eq!(user_sum + omnibus_bal, 0);

            let mut expected_credited: i128 = 0;
            let mut seen_txouts = HashSet::new();
            for rec in tracker.records.values() {
                if rec.state == DepositState::Finalized {
                    let inserted = seen_txouts.insert((rec.event.txid.clone(), rec.event.vout));
                    prop_assert!(inserted, "duplicate finalized txout detected");
                    expected_credited += rec.event.amount_atomic;
                }
            }
            prop_assert_eq!(user_sum, expected_credited);
        }
    }
}
