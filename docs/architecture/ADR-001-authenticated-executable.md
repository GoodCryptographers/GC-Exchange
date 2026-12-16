# ADR-001: Executable API Authentication

## Status

Accepted for the current synthetic laboratory executable.

## Decision

The executable exchange API must use `build_authenticated_router` and an explicit scoped `ApiAuthGuard`. The unauthenticated router is not a runtime configuration and is not an approved production or shared-laboratory interface.

## Synthetic key behavior

The local executable registers deterministic synthetic Ed25519 verifying keys. The private seed values are available only to local test clients; they must never be used outside the isolated synthetic environment.

## Consequences

- Health remains public.
- Read operations require `Read` scope.
- Account and deposit operations require `Trade` scope.
- Withdrawal and approval operations require `Withdraw` scope.
- The loopback-only bind guard remains mandatory.
- Production deployment requires an external key registry and distributed replay store.
