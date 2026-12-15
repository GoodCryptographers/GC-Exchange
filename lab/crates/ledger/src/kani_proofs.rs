use super::*;

/// Proves H-005: `InMemoryLedger::post_entry` preserves `total_balance_sum == 0`,
/// `total_postings_sum == 0`, and `non_negativity_holds` (`user_alice >= 0`,
/// `user_bob >= 0`) across both `Ok` and `Err` outcomes for symbolic deposit and
/// transfer amounts.
#[kani::proof]
#[kani::unwind(128)]
fn prove_double_entry_conservation_and_non_negativity() {
    let deposit_amt: i128 = kani::any();
    let transfer_amt: i128 = kani::any();
    // Unary negation of i128::MIN overflows in two's complement arithmetic.
    kani::assume(deposit_amt != i128::MIN);
    kani::assume(transfer_amt != i128::MIN);

    let ledger = InMemoryLedger::new();
    ledger
        .create_account("sys_omnibus_btc", "SYN_BTC", AccountKind::SystemOmnibus)
        .unwrap();
    ledger
        .create_account("user_alice", "SYN_BTC", AccountKind::UserLiability)
        .unwrap();
    ledger
        .create_account("user_bob", "SYN_BTC", AccountKind::UserLiability)
        .unwrap();

    let dep_res = ledger.post_entry(
        "idem-dep",
        "corr-dep",
        "symbolic deposit",
        vec![
            Posting {
                account_id: "sys_omnibus_btc".to_string(),
                amount_atomic: -deposit_amt,
            },
            Posting {
                account_id: "user_alice".to_string(),
                amount_atomic: deposit_amt,
            },
        ],
    );
    if deposit_amt <= 0 {
        assert!(dep_res.is_err());
    } else {
        assert!(dep_res.is_ok());
    }

    let inv_after_dep = ledger.verify_invariants();
    assert_eq!(inv_after_dep.total_balance_sum, 0);
    assert_eq!(inv_after_dep.total_postings_sum, 0);
    assert!(inv_after_dep.conservation_holds);
    assert!(inv_after_dep.non_negativity_holds);
    assert!(inv_after_dep.is_green());
    assert!(ledger.get_balance("user_alice").unwrap() >= 0);
    assert!(ledger.get_balance("user_bob").unwrap() >= 0);

    let _xfer_res = ledger.post_entry(
        "idem-xfer",
        "corr-xfer",
        "symbolic transfer",
        vec![
            Posting {
                account_id: "user_alice".to_string(),
                amount_atomic: -transfer_amt,
            },
            Posting {
                account_id: "user_bob".to_string(),
                amount_atomic: transfer_amt,
            },
        ],
    );

    let inv_after_xfer = ledger.verify_invariants();
    assert_eq!(inv_after_xfer.total_balance_sum, 0);
    assert_eq!(inv_after_xfer.total_postings_sum, 0);
    assert!(inv_after_xfer.conservation_holds);
    assert!(inv_after_xfer.non_negativity_holds);
    assert!(inv_after_xfer.is_green());
    assert!(ledger.get_balance("user_alice").unwrap() >= 0);
    assert!(ledger.get_balance("user_bob").unwrap() >= 0);
}
