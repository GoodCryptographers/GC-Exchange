//! GC-EXCHANGE Synthetic-Only HTTP Server Binary.
//!
//! Enforces `SECURITY.md` isolation boundaries by refusing to bind to any non-loopback
//! interface. Defaults to `127.0.0.1:8088` and allows overriding via `GCEX_BIND_ADDR`
//! strictly for loopback addresses (e.g., `127.0.0.1:<port>` or `[::1]:<port>`).

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::process::ExitCode;

use exchange_api::{AppState, build_router};
use signing_policy::PolicyConfig;
use tokio::net::TcpListener;

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8088";
const DEFAULT_FROST_SEED: u64 = 20261214;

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

    let state = AppState::new_synthetic(synthetic_policy_config(), DEFAULT_FROST_SEED);
    let app = build_router(state);

    let listener = match TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("error: failed to bind synthetic API listener on {addr}: {err}");
            return ExitCode::FAILURE;
        }
    };

    println!("GC-EXCHANGE synthetic-isolated API listening on http://{addr}");
    if let Err(err) = axum::serve(listener, app).await {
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
