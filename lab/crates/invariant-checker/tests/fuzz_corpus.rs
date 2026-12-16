//! Deterministic seeded byte-stream fuzz corpus & malformed-input harness (`H-002`, `H-003`,
//! `H-006`, `H-007`, `H-009`).
//!
//! Runs deterministically inside `cargo test --offline` with `unsafe_code = "forbid"`.

use std::collections::{BTreeSet, HashSet};

use axum::http::{HeaderMap, HeaderValue, Method, Uri};
use ed25519_dalek::SigningKey;
use exchange_api::auth::{
    ApiAuthGuard, ApiKeyEntry, ApiScope, HEADER_KEY_ID, HEADER_NONCE, HEADER_SIGNATURE,
    HEADER_TIMESTAMP_MS, build_canonical_signing_string, canonicalize_query, sign_canonical_request,
};
use frost_ed25519 as frost_ed;
use frost_secp256k1 as frost_secp;
use matching_engine::{
    Fill, MatchingEngine, Order, SelfTradePolicy, Side, compute_dust_leaked_atomic,
};
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use signing_policy::WithdrawalIntent;

const CORPUS_CASES: usize = 512;

fn gen_adversarial_utf8_string(rng: &mut ChaCha20Rng, max_len: usize) -> String {
    const TOKENS: &[&str] = &[
        "",
        "\0",
        "\n",
        "\r\n",
        "|",
        ":",
        "&",
        "=",
        "/",
        "\\",
        "%",
        "%00",
        "%2F",
        "ab",
        "a",
        "bc",
        "c",
        "SYN_BTC",
        "€",
        "🦀",
        "𐍈",
        "syn_vault\0evil",
    ];
    let mode = rng.gen_range(0..4);
    match mode {
        0 => {
            let count = rng.gen_range(0..=8);
            let mut out = String::new();
            for _ in 0..count {
                let tok = TOKENS[rng.gen_range(0..TOKENS.len())];
                out.push_str(tok);
            }
            out
        }
        1 => {
            let len = rng.gen_range(0..=max_len);
            let mut raw = vec![0u8; len];
            rng.fill(raw.as_mut_slice());
            String::from_utf8_lossy(&raw).into_owned()
        }
        2 => {
            let len = rng.gen_range(0..=max_len);
            (0..len)
                .map(|_| {
                    let choices = ['a', 'b', 'c', '\0', '\n', '&', '=', '|', ':', 'é', '中'];
                    choices[rng.gen_range(0..choices.len())]
                })
                .collect()
        }
        _ => String::new(),
    }
}

fn pick_edge_i128(rng: &mut ChaCha20Rng) -> i64 {
    match rng.gen_range(0..10) {
        0 => 0,
        1 => 1,
        2 => -1,
        3 => i64::MIN,
        4 => i64::MAX,
        5 => i64::MIN + 1,
        6 => i64::MAX - 1,
        7 => i64::MIN,
        8 => i64::MAX,
        _ => rng.r#gen::<i64>(),
    }
}

#[test]
fn fuzz_canonical_intent_serialization_no_panics_and_bijective() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4830_3039_5F46_555A);
    let mut seen_intents: HashSet<(String, String, String, i64, String, u64)> =
        HashSet::with_capacity(CORPUS_CASES);
    let mut seen_encodings: HashSet<Vec<u8>> = HashSet::with_capacity(CORPUS_CASES);
    let mut seen_digests: HashSet<[u8; 32]> = HashSet::with_capacity(CORPUS_CASES);

    let edge_amounts = [0i64, 1, -1, i64::MIN, i64::MAX];

    for case_idx in 0..CORPUS_CASES {
        let amount_atomic = if case_idx < edge_amounts.len() {
            edge_amounts[case_idx]
        } else {
            pick_edge_i128(&mut rng)
        };
        let nonce = match case_idx {
            0 => 0,
            1 => 1,
            2 => u64::MAX,
            _ => rng.r#gen::<u64>(),
        };

        let intent = WithdrawalIntent {
            intent_id: gen_adversarial_utf8_string(&mut rng, 48),
            account_id: gen_adversarial_utf8_string(&mut rng, 48),
            asset: gen_adversarial_utf8_string(&mut rng, 24),
            amount_atomic,
            destination: gen_adversarial_utf8_string(&mut rng, 64),
            nonce,
        };

        let bytes = intent.canonical_bytes();
        let digest = intent.digest();
        assert_eq!(bytes, intent.canonical_bytes());
        assert_eq!(digest, intent.digest());
        assert!(bytes.starts_with(b"GCEX-V1-WITHDRAWAL-INTENT"));

        let key = (
            intent.intent_id.clone(),
            intent.account_id.clone(),
            intent.asset.clone(),
            intent.amount_atomic,
            intent.destination.clone(),
            intent.nonce,
        );
        if seen_intents.insert(key) {
            assert!(
                seen_encodings.insert(bytes.clone()),
                "canonical_bytes collision at case {case_idx}"
            );
            assert!(
                seen_digests.insert(digest),
                "digest collision at case {case_idx}"
            );
        }

        // Delimiter-boundary shift check: moving the last char of intent_id into account_id
        // (or prepending "\0" to account_id) must always yield a distinct canonical encoding.
        let mut shifted = intent.clone();
        shifted.account_id.insert(0, '\0');
        assert_ne!(bytes, shifted.canonical_bytes());
        assert_ne!(digest, shifted.digest());

        // Single-bit flip in amount_atomic must always change canonical encoding & digest.
        let mut flipped_amt = intent.clone();
        flipped_amt.amount_atomic = intent.amount_atomic ^ 1;
        assert_ne!(bytes, flipped_amt.canonical_bytes());
        assert_ne!(digest, flipped_amt.digest());
    }
}

fn gen_mutated_query(rng: &mut ChaCha20Rng) -> String {
    const FRAGS: &[&str] = &[
        "",
        "=",
        "a=1",
        "b=2",
        "a=1&b=2",
        "b=2&a=1",
        "missing_eq",
        "=empty_key",
        "empty_val=",
        "dup=1&dup=2&dup=1",
        "pct=%00&pct2=%2F&bad=%ZZ",
        "&&&",
        "k==v=1",
        "z=9&a=0&m=",
    ];
    if rng.gen_range(0..3) == 0 {
        return FRAGS[rng.gen_range(0..FRAGS.len())].to_string();
    }
    let seg_count = rng.gen_range(0..=7);
    let mut parts = Vec::with_capacity(seg_count);
    let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789=-_%&.:/";
    for _ in 0..seg_count {
        let len = rng.gen_range(0..=14);
        let mut seg = String::with_capacity(len);
        for _ in 0..len {
            let b = alphabet[rng.gen_range(0..alphabet.len())];
            seg.push(b as char);
        }
        parts.push(seg);
    }
    parts.join("&")
}

fn build_garbage_sig(rng: &mut ChaCha20Rng, valid_sig: &str) -> String {
    match rng.gen_range(0..6) {
        0 => String::new(),
        1 => "not-valid-hex-zzzz".to_string(),
        2 => valid_sig[..valid_sig.len() / 2].to_string(), // truncated 32-byte hex
        3 => format!("{valid_sig}00"),                    // 65-byte hex
        4 => {
            // Flip one hex nibble of an otherwise valid 64-byte signature
            let mut chars: Vec<char> = valid_sig.chars().collect();
            let idx = rng.gen_range(0..chars.len());
            chars[idx] = if chars[idx] == '0' { '1' } else { '0' };
            chars.into_iter().collect()
        }
        _ => {
            let len = rng.gen_range(0..=160);
            let mut raw = vec![0u8; len];
            rng.fill(raw.as_mut_slice());
            hex::encode(raw)
        }
    }
}

#[test]
fn fuzz_http_auth_canonicalizer_and_guard_rejects_malformed_inputs() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4830_3037_4155_5448);

    let sk = SigningKey::from_bytes(&[0x5Au8; 32]);
    let guard = ApiAuthGuard::new(vec![ApiKeyEntry {
        key_id: "fuzz-key-1".to_string(),
        verifying_key: sk.verifying_key(),
        scopes: BTreeSet::from([ApiScope::Read, ApiScope::Trade]),
    }]);

    let now_ms: i64 = 1_700_000_000_000;
    let methods = [Method::GET, Method::POST, Method::DELETE, Method::PUT];
    let paths = ["/v1/accounts", "/v1/orders", "/v1/ledger/invariants", "/"];

    for case_idx in 0..CORPUS_CASES {
        let raw_query = gen_mutated_query(&mut rng);
        let canon = canonicalize_query(Some(&raw_query));
        // Idempotence: canonicalizing an already canonical query must produce the same string.
        assert_eq!(canonicalize_query(Some(&canon)), canon);

        // Order-invariance: reversing ampersand-separated segments produces identical canonical query.
        let mut reversed_segs: Vec<&str> = raw_query.split('&').collect();
        reversed_segs.reverse();
        let reversed_query = reversed_segs.join("&");
        assert_eq!(canonicalize_query(Some(&reversed_query)), canon);

        let body_len = rng.gen_range(0..=256);
        let mut body = vec![0u8; body_len];
        rng.fill(body.as_mut_slice());

        // Also feed arbitrary UTF-8 (including NULs and newlines) into canonicalize_query & signing string.
        let raw_utf8_query = gen_adversarial_utf8_string(&mut rng, 40);
        let _ = canonicalize_query(Some(&raw_utf8_query));
        let _ = build_canonical_signing_string(
            "fuzz-key-1",
            "POST",
            "/v1/fuzz",
            Some(&raw_utf8_query),
            &body,
            now_ms,
            &format!("n-{case_idx}"),
        );

        let method = &methods[rng.gen_range(0..methods.len())];
        let path = paths[rng.gen_range(0..paths.len())];
        let uri_str = if raw_query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{raw_query}")
        };
        let uri: Uri = uri_str.parse().unwrap_or_else(|_| Uri::from_static("/v1/fallback?a=1"));

        let nonce = format!("nonce-{case_idx}");
        let valid_sig = sign_canonical_request(
            &sk,
            "fuzz-key-1",
            method.as_str(),
            uri.path(),
            uri.query(),
            &body,
            now_ms,
            &nonce,
        );

        let mut headers = HeaderMap::new();
        let mutation = rng.gen_range(0..7);
        match mutation {
            0 => {
                // Garbage / corrupted signature hex
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&now_ms.to_string()).expect("digits"),
                );
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                let bad_sig = build_garbage_sig(&mut rng, &valid_sig);
                if let Ok(hv) = HeaderValue::from_str(&bad_sig) {
                    headers.insert(HEADER_SIGNATURE, hv);
                }
            }
            1 => {
                // Unknown key_id with otherwise valid signature
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("unknown-key"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&now_ms.to_string()).expect("digits"),
                );
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                headers.insert(
                    HEADER_SIGNATURE,
                    HeaderValue::from_str(&valid_sig).expect("hex"),
                );
            }
            2 => {
                // Non-numeric / garbage timestamp
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(HEADER_TIMESTAMP_MS, HeaderValue::from_static("not-an-i64"));
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                headers.insert(
                    HEADER_SIGNATURE,
                    HeaderValue::from_str(&valid_sig).expect("hex"),
                );
            }
            3 => {
                // Skewed timestamp outside ±30_000 ms window
                let skewed_ts = now_ms + if case_idx.is_multiple_of(2) { 60_000 } else { -60_000 };
                let sig = sign_canonical_request(
                    &sk,
                    "fuzz-key-1",
                    method.as_str(),
                    uri.path(),
                    uri.query(),
                    &body,
                    skewed_ts,
                    &nonce,
                );
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&skewed_ts.to_string()).expect("digits"),
                );
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                headers.insert(HEADER_SIGNATURE, HeaderValue::from_str(&sig).expect("hex"));
            }
            4 => {
                // Empty nonce or non-UTF-8 header bytes
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&now_ms.to_string()).expect("digits"),
                );
                if case_idx.is_multiple_of(2) {
                    headers.insert(HEADER_NONCE, HeaderValue::from_static(""));
                } else {
                    headers.insert(
                        HEADER_NONCE,
                        HeaderValue::from_bytes(&[0xFF, 0xFE, 0x80]).expect("non-utf8 header"),
                    );
                }
                headers.insert(
                    HEADER_SIGNATURE,
                    HeaderValue::from_str(&valid_sig).expect("hex"),
                );
            }
            5 => {
                // Body tampered after signing
                let mut tampered = body.clone();
                tampered.push(0x41);
                let bad_sig = sign_canonical_request(
                    &sk,
                    "fuzz-key-1",
                    method.as_str(),
                    uri.path(),
                    uri.query(),
                    &tampered,
                    now_ms,
                    &nonce,
                );
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&now_ms.to_string()).expect("digits"),
                );
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                headers.insert(
                    HEADER_SIGNATURE,
                    HeaderValue::from_str(&bad_sig).expect("hex"),
                );
            }
            _ => {
                // Insufficient scope: request Withdraw scope using a Read+Trade-only key
                headers.insert(HEADER_KEY_ID, HeaderValue::from_static("fuzz-key-1"));
                headers.insert(
                    HEADER_TIMESTAMP_MS,
                    HeaderValue::from_str(&now_ms.to_string()).expect("digits"),
                );
                headers.insert(
                    HEADER_NONCE,
                    HeaderValue::from_str(&nonce).expect("ascii nonce"),
                );
                headers.insert(
                    HEADER_SIGNATURE,
                    HeaderValue::from_str(&valid_sig).expect("hex"),
                );
            }
        }

        let required_scope = if mutation == 6 {
            ApiScope::Withdraw
        } else {
            ApiScope::Trade
        };
        let res = guard.verify_http_request_at(
            method,
            &uri,
            &headers,
            &body,
            required_scope,
            now_ms,
        );
        assert!(
            res.is_err(),
            "malformed/unauthorized fuzzed request unexpectedly accepted at case {case_idx}"
        );
    }
}

#[test]
fn fuzz_frost_deserializers_reject_corrupt_wire_bytes_without_panic() {
    let mut rng = ChaCha20Rng::seed_from_u64(0x4652_4F53_545F_3233);

    for case_idx in 0..CORPUS_CASES {
        let len = case_idx % 129; // covers every length in 0..=128 multiple times
        let mut buf = vec![0u8; len];
        match case_idx {
            0..=2 => {} // all-zero slices
            3..=5 => buf.fill(0xFF),
            _ => rng.fill(buf.as_mut_slice()),
        }

        let ed_sig = frost_ed::Signature::deserialize(&buf);
        let ed_share = frost_ed::round2::SignatureShare::deserialize(&buf);
        let ed_comm = frost_ed::round1::SigningCommitments::deserialize(&buf);

        let secp_sig = frost_secp::Signature::deserialize(&buf);
        let secp_share = frost_secp::round2::SignatureShare::deserialize(&buf);
        let secp_comm = frost_secp::round1::SigningCommitments::deserialize(&buf);

        // All-zero and all-0xFF buffers must never decode as valid FROST wire objects.
        if case_idx <= 5 {
            assert!(ed_sig.is_err());
            assert!(ed_share.is_err());
            assert!(ed_comm.is_err());
            assert!(secp_sig.is_err());
            assert!(secp_share.is_err());
            assert!(secp_comm.is_err());
        }

        // Empty or grossly oversized buffers must always fail deserialization cleanly.
        if len == 0 || len > 100 {
            assert!(ed_sig.is_err());
            assert!(ed_share.is_err());
            assert!(ed_comm.is_err());
            assert!(secp_sig.is_err());
            assert!(secp_share.is_err());
            assert!(secp_comm.is_err());
        }
    }
}

fn decode_price_or_qty(rng: &mut ChaCha20Rng, byte: u8) -> i128 {
    match byte % 16 {
        0 => 0,
        1 => -1,
        2 => i128::MAX,
        3 => i128::MAX / 2,
        4 => i128::MIN,
        5 => 1,
        6..=10 => (rng.gen_range(1..=50) as i128) * 100,
        _ => rng.gen_range(1..=10_000) as i128,
    }
}

#[test]
fn fuzz_matching_engine_byte_stream_preserves_conservation_and_zero_dust() {
    let mut master_rng = ChaCha20Rng::seed_from_u64(0x4830_3036_4D41_5443);
    let traders = ["t0", "t1", "t2", "t3"];
    let fee_schedule = [0i128, 1, 25, 150, 500, 10_000];

    for stream_idx in 0..CORPUS_CASES {
        let fee_bps = fee_schedule[stream_idx % fee_schedule.len()];
        let mut engine = MatchingEngine::new(fee_bps).expect("valid fee_bps");

        for (t_idx, trader) in traders.iter().enumerate() {
            engine.register_trader(trader).expect("register trader");
            engine
                .deposit_base(trader, 100_000_000, &format!("fb-{stream_idx}-{t_idx}"))
                .expect("deposit base");
            engine
                .deposit_quote(
                    trader,
                    10_000_000_000_000,
                    &format!("fq-{stream_idx}-{t_idx}"),
                )
                .expect("deposit quote");
        }

        let stream_len = 96 + (stream_idx % 64);
        let mut byte_stream = vec![0u8; stream_len];
        master_rng.fill(byte_stream.as_mut_slice());

        let mut seq: u64 = 1;
        let mut active_orders: Vec<String> = Vec::new();
        let mut executed_fills: Vec<(Fill, Side)> = Vec::new();

        for (op_idx, chunk) in byte_stream.as_chunks::<4>().0.iter().enumerate() {
            let op_code = chunk[0] % 5;
            let trader = traders[(chunk[1] as usize) % traders.len()];
            let stp = if chunk[1] & 0x80 != 0 {
                SelfTradePolicy::RejectTaker
            } else {
                SelfTradePolicy::CancelResting
            };

            match op_code {
                0..=3 => {
                    let side = if op_code.is_multiple_of(2) {
                        Side::Bid
                    } else {
                        Side::Ask
                    };
                    let price_ticks = decode_price_or_qty(&mut master_rng, chunk[2]);
                    let qty_atomic = decode_price_or_qty(&mut master_rng, chunk[3]);
                    let order_id = format!("fuzz-{stream_idx}-{op_idx}");

                    let order = Order {
                        order_id: order_id.clone(),
                        account_id: trader.to_string(),
                        side,
                        price_ticks,
                        qty_atomic,
                        seq,
                    };
                    seq += 1;

                    if let Ok(res) = engine.submit_order_with_policy(order, stp) {
                        for cancelled in &res.cancelled_resting {
                            active_orders.retain(|id| id != &cancelled.order_id);
                        }
                        if res.resting_order.is_some() {
                            active_orders.push(order_id);
                        }
                        for fill in res.fills {
                            executed_fills.push((fill, side));
                        }
                    }
                }
                _ => {
                    if !active_orders.is_empty() && !chunk[2].is_multiple_of(4) {
                        let idx = (chunk[3] as usize) % active_orders.len();
                        let target_id = active_orders.swap_remove(idx);
                        let _ = engine.cancel_order(&target_id);
                    } else {
                        let _ = engine.cancel_order("nonexistent-fuzz-order");
                    }
                }
            }

            // Verify book remains uncrossed after every operation.
            if let (Some(best_bid), Some(best_ask)) =
                (engine.book().best_bid(), engine.book().best_ask())
            {
                assert!(
                    best_bid.price_ticks < best_ask.price_ticks,
                    "crossed book detected in stream {stream_idx} op {op_idx}"
                );
            }
        }

        let base_report = engine.base_ledger().verify_invariants();
        let quote_report = engine.quote_ledger().verify_invariants();
        assert!(
            base_report.is_green(),
            "base ledger invariant failed in stream {stream_idx}: {base_report:?}"
        );
        assert!(
            quote_report.is_green(),
            "quote ledger invariant failed in stream {stream_idx}: {quote_report:?}"
        );

        let dust = compute_dust_leaked_atomic(
            engine.base_ledger(),
            engine.quote_ledger(),
            &executed_fills,
        );
        assert_eq!(
            dust, 0,
            "dust leakage detected in stream {stream_idx}: {dust}"
        );
    }
}
