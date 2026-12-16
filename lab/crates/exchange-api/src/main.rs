//! GC-EXCHANGE loopback HTTP server for the synthetic lab and optional fixed-host Binance Spot Testnet adapter.
//!
//! Enforces `SECURITY.md` isolation boundaries by refusing to bind to any non-loopback
//! interface. Defaults to `127.0.0.1:8088` and allows overriding via `GCEX_BIND_ADDR`
//! strictly for loopback addresses (e.g., `127.0.0.1:<port>` or `[::1]:<port>`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use exchange_api::{
    AppState, DurableAppState,
    auth::{ApiAuthGuard, ApiKeyEntry, ApiScope},
    build_authenticated_router, build_durable_authenticated_router,
};
use signing_policy::PolicyConfig;
use tokio::net::TcpListener;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8088";
const DEFAULT_FROST_SEED: u64 = 20261214;
const DEFAULT_DATABASE_URL: &str = "postgres://gcex_synthetic:gcex_synthetic_only_password@127.0.0.1:54329/gcex_lab";
const DEFAULT_REDIS_URL: &str = "redis://127.0.0.1:63799/0";
const DEFAULT_REDIS_STREAM: &str = "gcex:audit";

fn parse_loopback_bind_addr(raw: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = raw
        .parse()
        .map_err(|e| format!("invalid GCEX_BIND_ADDR '{raw}': {e}"))?;

    if !addr.ip().is_loopback() {
        return Err(format!(
            "SECURITY.md isolation violation: refusing to bind to non-loopback address '{addr}' (use 127.0.0.1:<port> or [::1]:<port>)"
        ));
    }

    Ok(addr)
}

fn synthetic_policy_config() -> PolicyConfig {
    PolicyConfig {
        allowed_destinations: BTreeSet::from([
            "syn_cold_vault_01".to_string(),
            "syn_cold_vault_02".to_string(),
        ]),
        authorized_approvers: BTreeSet::from([
            "ops_alice".to_string(),
            "sec_bob".to_string(),
            "risk_carol".to_string(),
        ]),
        min_approvals: 2,
        velocity_cap_atomic: 10_000_000,
        velocity_window_secs: 3600,
    }
}

fn synthetic_auth_guard() -> ApiAuthGuard {
    let read_key = SigningKey::from_bytes(&[0x11; 32]);
    let trade_key = SigningKey::from_bytes(&[0x22; 32]);
    let withdraw_key = SigningKey::from_bytes(&[0x33; 32]);

    ApiAuthGuard::new(vec![
        ApiKeyEntry {
            key_id: "synthetic-read".to_string(),
            verifying_key: read_key.verifying_key(),
            scopes: BTreeSet::from([ApiScope::Read]),
        },
        ApiKeyEntry {
            key_id: "synthetic-trade".to_string(),
            verifying_key: trade_key.verifying_key(),
            scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade]),
        },
        ApiKeyEntry {
            key_id: "synthetic-withdraw".to_string(),
            verifying_key: withdraw_key.verifying_key(),
            scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade, ApiScope::Withdraw]),
        },
    ])
}

#[tokio::main]
async fn main() -> ExitCode {
    let raw_addr = std::env::var("GCEX_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_string());
    let addr = match parse_loopback_bind_addr(&raw_addr) {
        Ok(addr) => addr,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let mode = std::env::var("GCEX_MODE").unwrap_or_else(|_| "synthetic".to_string());
    let mut relay_shutdown: Option<(
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    )> = None;

    let app = match mode.as_str() {
        "synthetic" => {
            let state = AppState::new_synthetic(synthetic_policy_config(), DEFAULT_FROST_SEED);
            build_authenticated_router(state, synthetic_auth_guard())
        }
        "durable" => {
            let database_url = std::env::var("DATABASE_URL")
                .unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_string());
            let redis_url = std::env::var("REDIS_URL")
                .unwrap_or_else(|_| DEFAULT_REDIS_URL.to_string());
            let redis_stream = std::env::var("GCEX_REDIS_STREAM")
                .unwrap_or_else(|_| DEFAULT_REDIS_STREAM.to_string());
            match DurableAppState::new(
                &database_url,
                &redis_url,
                &redis_stream,
                synthetic_policy_config(),
                DEFAULT_FROST_SEED,
            )
            .await
            {
                Ok(state) => {
                    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
                    let relay_handle = ledger::spawn_background_relay(
                        Arc::clone(&state.outbox),
                        Arc::clone(&state.redis_audit),
                        Duration::from_millis(250),
                        shutdown_rx,
                    );
                    relay_shutdown = Some((shutdown_tx, relay_handle));
                    let guard =
                        synthetic_auth_guard().with_postgres_replay_store(state.ledger.pool());
                    build_durable_authenticated_router(state, guard)
                }
                Err(msg) => {
                    eprintln!("error: failed to initialize durable mode: {msg}");
                    return ExitCode::FAILURE;
                }
            }
        }
        other => {
            eprintln!("error: unsupported GCEX_MODE '{other}' (use 'synthetic' or 'durable')");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("error: failed to bind synthetic API listener on {addr}: {err}");
            if let Some((shutdown_tx, relay_handle)) = relay_shutdown {
                let _ = shutdown_tx.send(true);
                let _ = relay_handle.await;
            }
            return ExitCode::FAILURE;
        }
    };

    println!("GC-EXCHANGE loopback API listening on http://{addr}");
    let serve_res = axum::serve(listener, app).await;

    if let Some((shutdown_tx, relay_handle)) = relay_shutdown {
        let _ = shutdown_tx.send(true);
        let _ = relay_handle.await;
    }

    if let Err(err) = serve_res {
        eprintln!("error: server terminated unexpectedly: {err}");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ipv4_and_ipv6_loopback_addresses() {
        let v4 = parse_loopback_bind_addr(DEFAULT_BIND_ADDR).expect("default loopback accepted");
        assert!(v4.ip().is_loopback());
        assert_eq!(v4.port(), 8088);

        let v6 = parse_loopback_bind_addr("[::1]:9090").expect("ipv6 loopback accepted");
        assert!(v6.ip().is_loopback());
        assert_eq!(v6.port(), 9090);
    }

    #[test]
    fn refuses_non_loopback_and_invalid_addresses() {
        assert!(parse_loopback_bind_addr("0.0.0.0:8088").is_err());
        assert!(parse_loopback_bind_addr("[::]:8088").is_err());
        assert!(parse_loopback_bind_addr("192.168.1.10:8088").is_err());
        assert!(parse_loopback_bind_addr("not-a-socket-addr").is_err());
    }
}
