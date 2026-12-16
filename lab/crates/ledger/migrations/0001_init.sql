-- GC Exchange Laboratory v0.1 — Double-Entry Ledger Schema (PostgreSQL 16)
-- Public atomic-unit contract: signed 64-bit integer amounts mapped to PostgreSQL BIGINT.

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
    escrow_entry_id UUID,
    receipt_json TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, nonce)
);

CREATE TABLE IF NOT EXISTS withdrawal_approvals (
    intent_id TEXT NOT NULL REFERENCES withdrawal_intents(intent_id) ON DELETE RESTRICT,
    approver TEXT NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (intent_id, approver)
);

-- Transactional audit outbox: ledger state transitions and pending audit events commit together.
-- A relay publishes pending rows to Redis and marks only successfully delivered rows.
CREATE TABLE IF NOT EXISTS audit_outbox (
    outbox_id BIGSERIAL PRIMARY KEY,
    correlation_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS audit_outbox_pending_idx
    ON audit_outbox (outbox_id)
    WHERE delivered_at IS NULL;

CREATE TABLE IF NOT EXISTS api_replay_nonces (
    key_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (key_id, nonce)
);

CREATE INDEX IF NOT EXISTS api_replay_nonces_expires_idx
    ON api_replay_nonces (expires_at_ms);

CREATE TABLE IF NOT EXISTS settled_fills (
    fill_id TEXT PRIMARY KEY,
    base_entry_id UUID NOT NULL REFERENCES journal_entries(entry_id) ON DELETE RESTRICT,
    quote_entry_id UUID NOT NULL REFERENCES journal_entries(entry_id) ON DELETE RESTRICT,
    payload_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
