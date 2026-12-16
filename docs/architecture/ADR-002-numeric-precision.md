# ADR-002: Public Numeric Precision

## Status

Accepted: signed 64-bit atomic units.

## Decision

All public ledger, deposit, transfer, withdrawal, and matching quantities use signed 64-bit integer atomic units. PostgreSQL stores the values in `BIGINT` columns.

Internal implementations may use wider intermediate types, but all public and persisted quantities must pass this contract:

- minimum persisted amount: `-9,223,372,036,854,775,807` for postings
- positive account and withdrawal amounts: `1..i64::MAX`
- zero is forbidden in postings
- zero amounts are not valid deposits or transfers
- every negation and addition must be checked
- JSON must encode amounts as integers, never decimal strings or floating-point numbers

## Required implementation

- API request schemas use `i64` / 64-bit JSON integers.
- PostgreSQL columns remain `BIGINT`.
- Rust ledger posting validation rejects values outside `i64` range.
- Withdrawal intents use `i64` canonical encodings.
- C++ and Java matching targets retain 64-bit integer quantities.
- JavaScript uses `BigInt` and must enforce `i64` bounds before settlement.

## Consequences

This avoids introducing PostgreSQL `NUMERIC(39,0)` and SQLx decimal conversion complexity before the laboratory has an application-wide need for 128-bit values. A future 128-bit migration requires a new ADR and cross-language protocol migration.
