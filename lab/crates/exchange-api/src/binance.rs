#[cfg(target_os = "macos")]
use std::process::Command;

use axum::{
    extract::Query,
    http::{HeaderValue, Method, StatusCode},
    response::IntoResponse,
    Json,
};
use hmac::{Hmac, Mac};
use reqwest::{header, Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

const TESTNET_BASE_URL: &str = "https://testnet.binance.vision";
const API_KEY_SERVICE: &str = "gcex-binance-testnet-api-key";
const API_SECRET_SERVICE: &str = "gcex-binance-testnet-api-secret";
#[cfg(target_os = "macos")]
const KEYCHAIN_ACCOUNT: &str = "gcex";

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug)]
struct Credentials {
    api_key: Zeroizing<String>,
    api_secret: Zeroizing<String>,
}

#[derive(Debug, Deserialize)]
pub struct SymbolQuery {
    symbol: String,
}

#[derive(Debug, Deserialize)]
pub struct OrderRequest {
    symbol: String,
    side: String,
    order_type: String,
    quantity: String,
    price: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CredentialStatus {
    configured: bool,
    provider: &'static str,
    environment: &'static str,
}

fn load_keychain_item(service: &str) -> Option<Zeroizing<String>> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-s",
                service,
                "-a",
                KEYCHAIN_ACCOUNT,
                "-w",
            ])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let mut output = output;
        let mut value = String::from_utf8(std::mem::take(&mut output.stdout)).ok()?;
        while value.ends_with(['\r', '\n']) {
            value.pop();
        }
        (!value.is_empty()).then(|| Zeroizing::new(value))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = service;
        None
    }
}

fn load_credentials() -> Result<Credentials, (StatusCode, String)> {
    let api_key = load_keychain_item(API_KEY_SERVICE).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Binance Spot Testnet API key is missing from macOS Keychain".to_string(),
        )
    })?;
    let api_secret = load_keychain_item(API_SECRET_SERVICE).ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Binance Spot Testnet API secret is missing from macOS Keychain".to_string(),
        )
    })?;
    Ok(Credentials {
        api_key,
        api_secret,
    })
}

fn http_client() -> Result<Client, (StatusCode, String)> {
    Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "HTTP client setup failed".to_string(),
            )
        })
}

fn build_url(path: &str, params: &[(String, String)]) -> Result<Url, (StatusCode, String)> {
    let mut url = Url::parse(TESTNET_BASE_URL).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Invalid fixed Testnet URL".to_string(),
        )
    })?;
    url.set_path(path);
    if !params.is_empty() {
        url.query_pairs_mut().extend_pairs(
            params
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_str())),
        );
    }
    Ok(url)
}

fn signed_url(
    path: &str,
    mut params: Vec<(String, String)>,
    api_secret: &str,
) -> Result<Url, (StatusCode, String)> {
    params.push((
        "timestamp".to_string(),
        chrono::Utc::now().timestamp_millis().to_string(),
    ));
    params.push(("recvWindow".to_string(), "5000".to_string()));
    let unsigned_url = build_url(path, &params)?;
    let query = unsigned_url.query().unwrap_or_default();
    let mut mac = HmacSha256::new_from_slice(api_secret.as_bytes()).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Request signing failed".to_string(),
        )
    })?;
    mac.update(query.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());
    let mut signed = unsigned_url;
    signed
        .query_pairs_mut()
        .append_pair("signature", &signature);
    Ok(signed)
}

async fn send_json(
    method: Method,
    url: Url,
    api_key: Option<&str>,
) -> Result<Value, (StatusCode, String)> {
    let client = http_client()?;
    let mut request = client.request(method, url);
    if let Some(api_key) = api_key {
        let mut key_header = HeaderValue::from_str(api_key).map_err(|_| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Invalid API key in Keychain".to_string(),
            )
        })?;
        key_header.set_sensitive(true);
        request = request.header(header::HeaderName::from_static("x-mbx-apikey"), key_header);
    }
    let response = request.send().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Binance Spot Testnet request failed".to_string(),
        )
    })?;
    if !response.status().is_success() {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "Binance Spot Testnet returned HTTP {}",
                response.status().as_u16()
            ),
        ));
    }
    response.json::<Value>().await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Binance Spot Testnet returned invalid JSON".to_string(),
        )
    })
}

fn valid_symbol(symbol: &str) -> bool {
    (5..=20).contains(&symbol.len())
        && symbol
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

fn valid_decimal(value: &str) -> bool {
    if value.is_empty() || value.len() > 40 {
        return false;
    }
    let mut dot_seen = false;
    let mut digit_seen = false;
    let mut nonzero_seen = false;
    for byte in value.bytes() {
        match byte {
            b'0'..=b'9' => {
                digit_seen = true;
                nonzero_seen |= byte != b'0';
            }
            b'.' if !dot_seen => dot_seen = true,
            _ => return false,
        }
    }
    digit_seen && nonzero_seen
}

fn error_response(error: (StatusCode, String)) -> impl IntoResponse {
    (error.0, Json(serde_json::json!({ "error": error.1 })))
}

pub async fn status() -> Json<CredentialStatus> {
    Json(CredentialStatus {
        configured: load_keychain_item(API_KEY_SERVICE).is_some()
            && load_keychain_item(API_SECRET_SERVICE).is_some(),
        provider: "Binance",
        environment: "Spot Testnet",
    })
}

pub async fn market(Query(query): Query<SymbolQuery>) -> Result<Json<Value>, impl IntoResponse> {
    if !valid_symbol(&query.symbol) {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Invalid symbol".to_string(),
        )));
    }
    let ticker_url = build_url(
        "/api/v3/ticker/24hr",
        &[("symbol".to_string(), query.symbol.clone())],
    )
    .map_err(error_response)?;
    let depth_url = build_url(
        "/api/v3/depth",
        &[
            ("symbol".to_string(), query.symbol),
            ("limit".to_string(), "20".to_string()),
        ],
    )
    .map_err(error_response)?;
    let (ticker, depth) = tokio::try_join!(
        send_json(Method::GET, ticker_url, None),
        send_json(Method::GET, depth_url, None),
    )
    .map_err(error_response)?;
    Ok(Json(
        serde_json::json!({ "ticker": ticker, "depth": depth }),
    ))
}

pub async fn account() -> Result<Json<Value>, impl IntoResponse> {
    let credentials = load_credentials().map_err(error_response)?;
    let url =
        signed_url("/api/v3/account", vec![], &credentials.api_secret).map_err(error_response)?;
    send_json(Method::GET, url, Some(&credentials.api_key))
        .await
        .map(Json)
        .map_err(error_response)
}

pub async fn place_order(
    Json(order): Json<OrderRequest>,
) -> Result<Json<Value>, impl IntoResponse> {
    if !valid_symbol(&order.symbol) {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Invalid symbol".to_string(),
        )));
    }
    let side = order.side.to_ascii_uppercase();
    if side != "BUY" && side != "SELL" {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Side must be BUY or SELL".to_string(),
        )));
    }
    let order_type = order.order_type.to_ascii_uppercase();
    if order_type != "LIMIT" && order_type != "MARKET" {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Order type must be LIMIT or MARKET".to_string(),
        )));
    }
    if !valid_decimal(&order.quantity) {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Quantity must be a positive decimal".to_string(),
        )));
    }
    let mut params = vec![
        ("symbol".to_string(), order.symbol),
        ("side".to_string(), side),
        ("type".to_string(), order_type.clone()),
        ("quantity".to_string(), order.quantity),
        ("newOrderRespType".to_string(), "FULL".to_string()),
    ];
    if order_type == "LIMIT" {
        let price = order
            .price
            .as_deref()
            .filter(|value| valid_decimal(value))
            .ok_or_else(|| {
                error_response((
                    StatusCode::BAD_REQUEST,
                    "Limit orders require a positive decimal price".to_string(),
                ))
            })?;
        params.push(("timeInForce".to_string(), "GTC".to_string()));
        params.push(("price".to_string(), price.to_string()));
    } else if order.price.is_some() {
        return Err(error_response((
            StatusCode::BAD_REQUEST,
            "Market orders must not include a price".to_string(),
        )));
    }

    let credentials = load_credentials().map_err(error_response)?;
    let url =
        signed_url("/api/v3/order", params, &credentials.api_secret).map_err(error_response)?;
    send_json(Method::POST, url, Some(&credentials.api_key))
        .await
        .map(Json)
        .map_err(error_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_symbols_without_allowing_url_input() {
        assert!(valid_symbol("BTCUSDT"));
        assert!(valid_symbol("ETHUSDT"));
        assert!(!valid_symbol("BTC/USDT"));
        assert!(!valid_symbol("https://example.com"));
        assert!(!valid_symbol("btcUsdt"));
    }

    #[test]
    fn accepts_positive_decimal_strings_without_float_conversion() {
        assert!(valid_decimal("0.001"));
        assert!(valid_decimal("12"));
        assert!(!valid_decimal("0"));
        assert!(!valid_decimal("-1"));
        assert!(!valid_decimal("1e-3"));
        assert!(!valid_decimal("1.2.3"));
    }

    #[test]
    fn constructs_only_the_fixed_testnet_origin() {
        let url = build_url(
            "/api/v3/ticker/price",
            &[("symbol".to_string(), "BTCUSDT".to_string())],
        )
        .expect("fixed Testnet URL");
        assert_eq!(url.origin().ascii_serialization(), TESTNET_BASE_URL);
        assert_eq!(url.path(), "/api/v3/ticker/price");
    }

    #[test]
    fn signs_the_exact_encoded_query_sent_to_binance() {
        let url = signed_url(
            "/api/v3/order",
            vec![
                ("symbol".to_string(), "BTCUSDT".to_string()),
                ("side".to_string(), "BUY".to_string()),
                ("type".to_string(), "LIMIT".to_string()),
                ("quantity".to_string(), "0.001".to_string()),
                ("price".to_string(), "45000.00".to_string()),
            ],
            "unit-test-secret",
        )
        .expect("signed URL");
        let unsigned_query = url
            .query()
            .and_then(|query| query.split_once("&signature="))
            .map(|(query, _)| query)
            .expect("signature is appended after the signed query");
        let mut mac = HmacSha256::new_from_slice(b"unit-test-secret").unwrap();
        mac.update(unsigned_query.as_bytes());
        assert_eq!(
            url.query_pairs()
                .find(|(key, _)| key == "signature")
                .map(|(_, value)| value.to_string()),
            Some(hex::encode(mac.finalize().into_bytes()))
        );
        assert_eq!(url.origin().ascii_serialization(), TESTNET_BASE_URL);
    }
}
