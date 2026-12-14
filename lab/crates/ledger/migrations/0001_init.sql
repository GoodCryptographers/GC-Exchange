-- GC Exchange Laboratory v0.1 — Double-Entry Ledger Schema (PostgreSQL 16)
-- Strictly synthetic accounts and atomic integer units (BIGINT / i64 mapped to i128 in Rust).

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    asset TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('SystemOmnibus', 'Escrow', 'UserLiability')),
    balance_atomic BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (kind = 'SystemOmnibus' OR balance_atomic >= 0)
);

CREATE TABLE IF NOT EXISTS journal_entries (
    entry_id UUID PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    correlation_id TEXT NOT NULL,
    description TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS postings (
    id BIGSERIAL PRIMARY KEY,
    entry_id UUID NOT NULL REFERENCES journal_entries(entry_id) ON DELETE RESTRICT,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    amount_atomic BIGINT NOT NULL CHECK (amount_atomic <> 0)
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT PRIMARY KEY,
    entry_id UUID NOT NULL REFERENCES journal_entries(entry_id) ON DELETE RESTRICT,
    payload_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS withdrawal_intents (
    intent_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(account_id) ON DELETE RESTRICT,
    asset TEXT NOT NULL,
    amount_atomic BIGINT NOT NULL CHECK (amount_atomic > 0),
    destination TEXT NOT NULL,
    nonce BIGINT NOT NULL,
    intent_digest_hex TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('Pending', 'Approved', 'Signed', 'BroadcastSimulated', 'Rejected')),
    signature_hex TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, nonce)
);
