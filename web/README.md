# GC-EXCHANGE Web Terminal

An institutional, OKX-inspired terminal for the **GC-Exchange** research laboratory, with isolated synthetic exchange/custody views and an optional Binance Spot Testnet view.

> Synthetic mode remains local and deterministic. Binance Testnet is a separate, explicit external mode for non-production market data and test orders. It never uses the synthetic ledger or custody state.

---

## Guarantees & Constraints

- **No external frontend dependencies**: Zero remote scripts, stylesheets, fonts, or third-party browser runtime dependencies. Synthetic mode runs offline; Testnet mode calls the local Rust adapter, which is the only component that contacts Binance.
- **100% Python-Free**: Pure HTML5, CSS3, and ES2022 JavaScript (`BigInt` + Canvas 2D).
- **Zero Floating-Point Money Math**: Every price tick, quantity, notional, fee (`17 bps`), escrow lock, and ledger posting uses exact ES2022 `BigInt` integer arithmetic, mirroring `GC-Exchange/lab/crates/matching-engine` and `GC-Exchange/lab/crates/ledger`.
- **Loopback-Only API Boundary**: The optional Rust lab connector strictly enforces loopback targets (`127.0.0.1`, `localhost`, `[::1]`) and rejects non-loopback hosts.
- **Testnet-only upstream**: The Rust adapter has a fixed `https://testnet.binance.vision` origin, requires HTTPS, rejects redirects, and never accepts a user-supplied upstream URL.
- **Credential isolation**: Testnet API credentials are read from macOS Keychain by the Rust process and are never returned to the browser or written to logs.

---

## Architecture

| File | Purpose |
| :--- | :--- |
| `index.html` | Single-page terminal with 4 views (`Spot Trade`, `Binance Testnet`, `FROST Custody & Withdrawals`, `Ledger & Invariants`). |
| `css/styles.css` | OKX-inspired dark pro exchange theme (`#0b0e11` canvas, `#121519` panels, `#1b2028` controls, `1px solid #232833` hairlines, `#00c087` emerald bids, `#f6465d` crimson asks, `tabular-nums` monospace). |
| `js/engine.js` | Pure ES2022 `BigInt` `OrderBook` + `MatchingEngine` (FIFO price-time priority, `CancelResting`/`RejectTaker` STP, `17 bps` zero-dust settlement), `DoubleEntryLedger`, synchronous FIPS 180-4 SHA-256 `AuditBus` (`GCEX-V1-AUDIT-CHAIN`), and `2-of-3` `FrostCustodyEngine` (`GCEX-V1-WITHDRAWAL-INTENT`, velocity cap, Round 1/Round 2 consume-on-sign). |
| `js/charts.js` | HiDPI `<canvas>` renderer with `ResizeObserver`, Candlesticks + Volume + MA7/MA25 + crosshair OHLCV tooltip, and cumulative Order Book Depth chart. |
| `js/api_client.js` | Zero-dependency ES2022 + WebCrypto Ed25519 authenticated loopback API client (**SYNTHETIC LOCALHOST LAB ONLY**), implementing the exact canonical signing format from `exchange-api/src/auth.rs` (`X-GCEX-Key-Id`, `X-GCEX-Timestamp-Ms`, `X-GCEX-Nonce`, `X-GCEX-Signature`). |
| `js/app.js` | UI controller, seeded deterministic synthetic market-maker, synthetic order ticket, FROST ceremony, authenticated Loopback API poller/outbox relay, and explicit Binance Testnet view. |
| `../lab/crates/exchange-api/src/binance.rs` | Fixed-host Binance Spot Testnet public market data, macOS Keychain credential lookup, signed account requests, and limited spot order requests. |
| `tests/verify_engine.mjs` | Standalone Node.js ESM verification suite (`node:assert/strict`) covering zero-dust math, STP, FROST consume-on-sign, unfunded rollback, SHA-256 `AuditBus` tamper detection, and loopback validation. |

---

## Running Synthetic Mode

Serve `GC-Exchange/web/` over any static local HTTP server (ES modules require HTTP rather than `file://` in most browsers):

```bash
npx --yes serve GC-Exchange/web -l 4173
```

Then open `http://127.0.0.1:4173` in your browser.

## Optional Binance Spot Testnet

This mode uses **testnet funds only**. Never configure a production API key here. The exposed key previously shared in chat should be revoked; create a replacement testnet key with the minimum permissions required and keep withdrawals disabled.

Store the replacement as two generic-password items in macOS Keychain Access:

| Item name (service) | Account | Password field |
| :--- | :--- | :--- |
| `gcex-binance-testnet-api-key` | `gcex` | Binance Spot Testnet API key |
| `gcex-binance-testnet-api-secret` | `gcex` | Binance Spot Testnet secret key |

Then start the local Rust adapter:

```bash
cd GC-Exchange/lab
cargo run -p exchange-api
```

Open the UI and select **Binance Testnet**. Public ticker and depth work without credentials. Account balances and order submission remain unavailable until both Keychain items are present. The order form requires an explicit confirmation for every submission. The Rust service listens on loopback only (`127.0.0.1:8088`); browser CORS is limited to the local UI origins.

The adapter exposes only Binance Spot Testnet `GET /api/v3/ticker/24hr`, `GET /api/v3/depth`, signed `GET /api/v3/account`, and signed `POST /api/v3/order`. It does not expose withdrawals, transfers, or a configurable upstream host.

### Optional: Connecting to the Local Rust `exchange-api` (`synthetic` or `durable`)

Start the synthetic laboratory backend locally (in-memory mode):

```bash
cd GC-Exchange/lab
cargo run -p exchange-api
```

Or start durable PostgreSQL + Redis mode (with persistent ledger, shared replay nonce store, and transactional audit outbox):

```bash
cd GC-Exchange/lab
GCEX_MODE=durable cargo run -p exchange-api
```

Both modes enforce Ed25519 request authentication on `/v1/*` routes using the canonical string from `exchange-api/src/auth.rs` (`GCEX-V1-HTTP-AUTH\n{KEY_ID}\n{METHOD}\n{PATH}\n{CANONICAL_SORTED_QUERY}\n{SHA256_HEX_BODY}\n{TIMESTAMP_MS}\n{NONCE}`) and headers `X-GCEX-Key-Id`, `X-GCEX-Timestamp-Ms`, `X-GCEX-Nonce`, and `X-GCEX-Signature`. The browser client (`js/api_client.js`) uses WebCrypto Ed25519 with the deterministic **SYNTHETIC LOCALHOST LAB ONLY** keys from `main.rs` (`synthetic-read`, `synthetic-trade`, `synthetic-withdraw`) and strictly restricts CORS/requests to loopback (`127.0.0.1`, `localhost`, `[::1]`).

- **Ledger & Invariants → Loopback API Connector**: click **Poll Now** (or the top-bar `127.0.0.1:8088` pill) to probe `/health` and signed `GET /v1/ledger/invariants` (displaying backend `mode`, live invariant counts, and `audit_outbox_pending` in durable mode). Click **Relay Audit Outbox** to invoke signed `POST /v1/audit/relay` (durable mode returns `{ "delivered": ... }`; synthetic mode returns HTTP 404). When offline, the terminal falls back gracefully to its in-browser deterministic engine.
- **FROST Custody & Withdrawals → Send to Loopback API**: enable the optional toggle to send signed synthetic `createAccount`, `deposit`, `requestWithdrawal`, and `approveWithdrawal` requests directly to your loopback `exchange-api` (`ops_alice`, `sec_bob`, `risk_carol`).

---

## Verification

Run syntax checks and the standalone Node.js ESM test suite:

```bash
node --check GC-Exchange/web/js/engine.js
node --check GC-Exchange/web/js/charts.js
node --check GC-Exchange/web/js/api_client.js
node --check GC-Exchange/web/js/app.js
node --check GC-Exchange/web/tests/verify_engine.mjs
node GC-Exchange/web/tests/verify_engine.mjs
```
