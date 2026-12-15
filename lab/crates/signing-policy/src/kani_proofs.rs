use super::*;

fn any_bounded_ascii_string<const MAX_LEN: usize>() -> String {
    let len: usize = kani::any();
    kani::assume(len <= MAX_LEN);
    let raw: [u8; MAX_LEN] = kani::any();
    let mut s = String::with_capacity(len);
    for i in 0..len {
        kani::assume(raw[i] < 0x80);
        s.push(raw[i] as char);
    }
    s
}

fn any_bounded_intent() -> WithdrawalIntent {
    WithdrawalIntent {
        intent_id: any_bounded_ascii_string::<4>(),
        account_id: any_bounded_ascii_string::<4>(),
        asset: any_bounded_ascii_string::<3>(),
        amount_atomic: kani::any(),
        destination: any_bounded_ascii_string::<3>(),
        nonce: kani::any(),
    }
}

fn assert_canonical_layout(intent: &WithdrawalIntent, bytes: &[u8]) {
    assert!(bytes.starts_with(DOMAIN_SEPARATOR));

    let mut offset = DOMAIN_SEPARATOR.len();

    let id_bytes = intent.intent_id.as_bytes();
    let id_len = u32::try_from(id_bytes.len()).unwrap();
    assert_eq!(&bytes[offset..offset + 4], &id_len.to_be_bytes());
    offset += 4;
    assert_eq!(&bytes[offset..offset + id_bytes.len()], id_bytes);
    offset += id_bytes.len();

    let acct_bytes = intent.account_id.as_bytes();
    let acct_len = u32::try_from(acct_bytes.len()).unwrap();
    assert_eq!(&bytes[offset..offset + 4], &acct_len.to_be_bytes());
    offset += 4;
    assert_eq!(&bytes[offset..offset + acct_bytes.len()], acct_bytes);
    offset += acct_bytes.len();

    let asset_bytes = intent.asset.as_bytes();
    let asset_len = u32::try_from(asset_bytes.len()).unwrap();
    assert_eq!(&bytes[offset..offset + 4], &asset_len.to_be_bytes());
    offset += 4;
    assert_eq!(&bytes[offset..offset + asset_bytes.len()], asset_bytes);
    offset += asset_bytes.len();

    assert_eq!(&bytes[offset..offset + 16], &intent.amount_atomic.to_be_bytes());
    offset += 16;

    let dest_bytes = intent.destination.as_bytes();
    let dest_len = u32::try_from(dest_bytes.len()).unwrap();
    assert_eq!(&bytes[offset..offset + 4], &dest_len.to_be_bytes());
    offset += 4;
    assert_eq!(&bytes[offset..offset + dest_bytes.len()], dest_bytes);
    offset += dest_bytes.len();

    assert_eq!(&bytes[offset..offset + 8], &intent.nonce.to_be_bytes());
    offset += 8;

    assert_eq!(offset, bytes.len());
}

/// Proves H-009: `WithdrawalIntent::canonical_bytes()` always begins with
/// `"GCEX-V1-WITHDRAWAL-INTENT"`, encodes exact length prefixes, and is injective
/// (two distinct intents never collide on `canonical_bytes()`).
#[kani::proof]
#[kani::unwind(128)]
fn prove_canonical_bytes_domain_prefix_and_bijection() {
    let a = any_bounded_intent();
    let b = any_bounded_intent();

    let bytes_a = a.canonical_bytes();
    let bytes_b = b.canonical_bytes();

    assert_canonical_layout(&a, &bytes_a);
    assert_canonical_layout(&b, &bytes_b);

    if a != b {
        assert_ne!(bytes_a, bytes_b);
    } else {
        assert_eq!(bytes_a, bytes_b);
    }
}

/// Proves H-004: sequential `SigningPolicyEngine::submit_intent` calls never allow
/// accepted cumulative withdrawal volume in the active window to exceed `cap`.
#[kani::proof]
#[kani::unwind(32)]
fn prove_velocity_cap_enforced_across_submissions() {
    let cap: i128 = kani::any();
    kani::assume(cap >= 0);

    let amt1: i128 = kani::any();
    let amt2: i128 = kani::any();

    let config = PolicyConfig {
        allowed_destinations: BTreeSet::from(["dest_1".to_string()]),
        authorized_approvers: BTreeSet::from(["approver_a".to_string()]),
        min_approvals: 1,
        velocity_cap_atomic: cap,
        velocity_window_secs: 3600,
    };
    let mut engine = SigningPolicyEngine::new(config);
    let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();

    let intent1 = WithdrawalIntent {
        intent_id: "w-1".to_string(),
        account_id: "alice".to_string(),
        asset: "SYN".to_string(),
        amount_atomic: amt1,
        destination: "dest_1".to_string(),
        nonce: 1,
    };
    let intent2 = WithdrawalIntent {
        intent_id: "w-2".to_string(),
        account_id: "alice".to_string(),
        asset: "SYN".to_string(),
        amount_atomic: amt2,
        destination: "dest_1".to_string(),
        nonce: 2,
    };

    let mut accepted_total: i128 = 0;

    if engine.submit_intent(intent1, now).is_ok() {
        assert!(amt1 > 0);
        assert!(amt1 <= cap);
        accepted_total = amt1;
    }

    if engine.submit_intent(intent2, now).is_ok() {
        assert!(amt2 > 0);
        accepted_total = accepted_total.checked_add(amt2).unwrap();
    }

    let window_sum: i128 = engine.velocity_log.iter().map(|(_, amt)| *amt).sum();
    assert_eq!(window_sum, accepted_total);
    assert!(accepted_total >= 0);
    assert!(accepted_total <= cap);
}
