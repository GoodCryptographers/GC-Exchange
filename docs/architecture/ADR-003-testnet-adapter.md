# ADR-003: Binance Spot Testnet Adapter Boundary

## Status

Accepted for the current laboratory terminal.

## Decision

Binance integration is a separate external adapter with no effect on the synthetic ledger or custody system of record.

The adapter:

- uses only `https://testnet.binance.vision`;
- stores API credentials only in the local macOS Keychain;
- returns redacted status without secret material;
- supports public market data, testnet account reads, and testnet spot orders;
- must never expose withdrawal or transfer operations;
- must remain behind the loopback-only exchange API listener.

## Authentication boundary

Testnet market data and status are public loopback operations. Testnet account and order operations use Testnet credentials held by the backend and are not synthetic ledger operations.

They must remain unreachable outside the loopback listener and must not be presented as custody-authorized or ledger-settled operations.

## Consequences

- Testnet orders do not alter GC-Exchange synthetic ledger balances.
- Testnet account balances are external observations, not reconciliation evidence.
- The synthetic withdrawal policy and MPC custody workflow do not govern external Testnet orders.
- A production deployment must not reuse this adapter or credentials.
