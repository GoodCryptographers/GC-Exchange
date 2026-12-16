//! GC-EXCHANGE Deterministic Evidence Bundle Reporter (`GCEX-10`).
//!
//! Runs the Wycheproof, FROST 2-of-3, signing-policy, double-entry ledger, and audit-chain
//! verification suites with an explicit deterministic seed and writes timestamped,
//! git-commit-tagged JSON + Markdown reports.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use chain_finality::{ChainFinalitySummary, run_reorg_finality_suite};
use chrono::{DateTime, Utc};
use crypto_harness::{
    FrostRunSummary, WycheproofSuiteSummary, run_frost_secp256k1_security_suite,
    run_frost_security_suite, run_wycheproof_ecdsa_secp256k1, run_wycheproof_ed25519,
};
use invariant_checker::{InvariantSuiteSummary, run_deterministic_invariant_simulation};
use key_lifecycle::{KeyLifecycleSummary, run_key_lifecycle_suite};
use matching_engine::{MatchingEngineSummary, run_matching_invariant_suite};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct EvidenceBundle {
    programme: String,
    sprint_id: String,
    generated_at: DateTime<Utc>,
    git_commit: String,
    git_worktree_clean: Option<bool>,
    git_dirty_path_count: Option<usize>,
    seed: u64,
    all_checks_green: bool,
    wycheproof_ed25519: WycheproofSuiteSummary,
    wycheproof_ecdsa_secp256k1: WycheproofSuiteSummary,
    frost_security_suite: FrostRunSummary,
    frost_secp256k1_security_suite: FrostRunSummary,
    invariant_simulation: InvariantSuiteSummary,
    matching_engine_suite: MatchingEngineSummary,
    chain_finality_suite: ChainFinalitySummary,
    key_lifecycle_suite: KeyLifecycleSummary,
}

fn current_git_sha() -> String {
    Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn current_git_dirty_path_count() -> Option<usize> {
    let output = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
        .ok()
        .filter(|output| output.status.success())?;
    Some(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| !line.is_empty())
            .count(),
    )
}

fn render_markdown(b: &EvidenceBundle) -> String {
    format!(
        r#"# GC-EXCHANGE Verification Evidence Report (`{sprint}`)

- **Generated At (UTC):** `{ts}`
- **Git Commit:** `{sha}`
- **Git Worktree:** `{worktree}`
- **Deterministic Seed:** `{seed}`
- **Overall Status:** **{status}**
- **Stack Mode:** 100% Python-Free, Isolated Synthetic Rust Laboratory

---

## 1. Wycheproof Cryptographic Vector Suites (`GCEX-01` / `H-001`)

| Suite | Total Vectors | Valid Passed | Invalid Rejected | Acceptable (Pass / Reject) | Failures | Status |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| `{ed_name}` | {ed_tot} | {ed_val} | {ed_inv} | {ed_ap} / {ed_ar} | {ed_fail} | {ed_st} |
| `{secp_name}` | {secp_tot} | {secp_val} | {secp_inv} | {secp_ap} / {secp_ar} | {secp_fail} | {secp_st} |

---

## 2. FROST Threshold-Signing Security Suite (`GCEX-02` / `H-002`, `H-003`)

| Check | `2-of-3` (Ed25519) | `2-of-3` (secp256k1) |
| :--- | :--- | :--- |
| Threshold Configuration | `{threshold}` | `{s_threshold}` |
| Synthetic DKG | `{dkg}` | `{s_dkg}` |
| Threshold Signing & Verification | `{sign}` | `{s_sign}` |
| Nonce Reuse Rejected (Consume-on-Sign) | `{nonce}` | `{s_nonce}` |
| Commitment Tampering / Substitution Rejected | `{comm}` | `{s_comm}` |
| Corrupted Partial Share Rejected (Identifiable Abort) | `{corrupt}` | `{s_corrupt}` |
| Sub-Threshold (`< t`) Signing Rejected | `{sub}` | `{s_sub}` |

---

## 3. End-to-End Ledger, Policy, FROST Binding & Audit Chain (`GCEX-03`, `GCEX-05`, `GCEX-10`)

| Invariant | Result |
| :--- | :--- |
| Operations Executed (Seed `{seed}`) | `{ops}` |
| Ledger Entries / Accounts | `{entries}` / `{accts}` |
| Global Balance Sum / Postings Sum | `{bsum}` / `{psum}` |
| Conservation Holds ($\sum \text{{debits}} = \sum \text{{credits}}$) | `{cons}` |
| Non-Negativity Holds (Zero Negative User Accounts) | `{nonneg}` |
| Idempotency Verified | `{idem}` |
| Policy Velocity Cap Enforced (`H-004`) | `{vel}` |
| 1-to-1 FROST Authorization Binding Verified (`H-009`) | `{bind}` |
| Hash-Chained Audit Continuity (`H-010`) | `{audit}` ({audit_cnt} events) |

---

## 4. Integer-Tick Matching Engine Invariants (`GCEX-04` / `H-006`)

| Invariant | Result |
| :--- | :--- |
| Orders Processed / Fills Executed (Seed `{seed}`) | `{me_orders}` / `{me_fills}` |
| Total Fees Collected (Atomic Units) | `{me_fees}` |
| Dust Leaked (Atomic Units) | `{me_dust}` |
| Price-Time Priority Holds | `{me_ptp}` |
| Base & Quote Ledger Conservation Holds | `{me_cons}` |
| Overall Status | `{me_st}` |

---

## 5. Synthetic Chain Reorg & Deposit Finality (`GCEX-07` / `H-008`)

| Invariant | Result |
| :--- | :--- |
| Blocks / Reorgs Simulated (Seed `{seed}`) | `{cf_blocks}` / `{cf_reorgs}` |
| Deposits Finalized / Quarantined on Reorg | `{cf_fin}` / `{cf_quar}` |
| Duplicate Credits Prevented | `{cf_dup}` |
| Ledger Conservation Holds | `{cf_cons}` |
| Hash-Chained Audit Continuity | `{cf_audit}` |
| Overall Status | `{cf_st}` |

---

## 6. Key Lifecycle, Rotation & HSM Boundary Invariants (`GCEX-08`)

| Invariant | Result |
| :--- | :--- |
| Epochs Rotated (Seed `{seed}`) | `{kl_rot}` |
| Dual-Validity Window Verification | `{kl_dual}` |
| Expired / Retired Epoch Rejected | `{kl_ret}` |
| Immediately Revoked Epoch Rejected | `{kl_rev}` |
| Active-Only Signing Enforced | `{kl_act}` |
| FROST 2-of-3 Epoch Rollover Verified | `{kl_frost}` |
| Overall Status | `{kl_st}` |
"#,
        sprint = b.sprint_id,
        ts = b.generated_at.to_rfc3339(),
        sha = b.git_commit,
        worktree = match b.git_dirty_path_count {
            Some(0) => "CLEAN".to_string(),
            Some(count) => format!("DIRTY ({count} changed paths)"),
            None => "UNKNOWN".to_string(),
        },
        seed = b.seed,
        status = if b.all_checks_green { "PASS (ALL GREEN)" } else { "FAIL" },
        ed_name = b.wycheproof_ed25519.suite_name,
        ed_tot = b.wycheproof_ed25519.total_vectors,
        ed_val = b.wycheproof_ed25519.valid_passed,
        ed_inv = b.wycheproof_ed25519.invalid_rejected,
        ed_ap = b.wycheproof_ed25519.acceptable_passed,
        ed_ar = b.wycheproof_ed25519.acceptable_rejected,
        ed_fail = b.wycheproof_ed25519.failures.len(),
        ed_st = if b.wycheproof_ed25519.is_green() { "PASS" } else { "FAIL" },
        secp_name = b.wycheproof_ecdsa_secp256k1.suite_name,
        secp_tot = b.wycheproof_ecdsa_secp256k1.total_vectors,
        secp_val = b.wycheproof_ecdsa_secp256k1.valid_passed,
        secp_inv = b.wycheproof_ecdsa_secp256k1.invalid_rejected,
        secp_ap = b.wycheproof_ecdsa_secp256k1.acceptable_passed,
        secp_ar = b.wycheproof_ecdsa_secp256k1.acceptable_rejected,
        secp_fail = b.wycheproof_ecdsa_secp256k1.failures.len(),
        secp_st = if b.wycheproof_ecdsa_secp256k1.is_green() { "PASS" } else { "FAIL" },
        threshold = b.frost_security_suite.threshold,
        dkg = b.frost_security_suite.dkg_succeeded,
        sign = b.frost_security_suite.threshold_sign_verified,
        nonce = b.frost_security_suite.nonce_reuse_rejected,
        comm = b.frost_security_suite.commitment_tampering_rejected,
        corrupt = b.frost_security_suite.corrupted_share_rejected,
        sub = b.frost_security_suite.sub_threshold_rejected,
        s_threshold = b.frost_secp256k1_security_suite.threshold,
        s_dkg = b.frost_secp256k1_security_suite.dkg_succeeded,
        s_sign = b.frost_secp256k1_security_suite.threshold_sign_verified,
        s_nonce = b.frost_secp256k1_security_suite.nonce_reuse_rejected,
        s_comm = b.frost_secp256k1_security_suite.commitment_tampering_rejected,
        s_corrupt = b.frost_secp256k1_security_suite.corrupted_share_rejected,
        s_sub = b.frost_secp256k1_security_suite.sub_threshold_rejected,
        ops = b.invariant_simulation.operations_executed,
        entries = b.invariant_simulation.ledger_report.entry_count,
        accts = b.invariant_simulation.ledger_report.account_count,
        bsum = b.invariant_simulation.ledger_report.total_balance_sum,
        psum = b.invariant_simulation.ledger_report.total_postings_sum,
        cons = b.invariant_simulation.ledger_report.conservation_holds,
        nonneg = b.invariant_simulation.ledger_report.non_negativity_holds,
        idem = b.invariant_simulation.idempotency_verified,
        vel = b.invariant_simulation.velocity_cap_enforced,
        bind = b.invariant_simulation.frost_authorization_binding_verified,
        audit = b.invariant_simulation.audit_chain_valid,
        audit_cnt = b.invariant_simulation.audit_events_recorded,
        me_orders = b.matching_engine_suite.orders_processed,
        me_fills = b.matching_engine_suite.fills_executed,
        me_fees = b.matching_engine_suite.total_fees_atomic,
        me_dust = b.matching_engine_suite.dust_leaked_atomic,
        me_ptp = b.matching_engine_suite.price_time_priority_holds,
        me_cons = b.matching_engine_suite.conservation_holds,
        me_st = if b.matching_engine_suite.is_green() { "PASS" } else { "FAIL" },
        cf_blocks = b.chain_finality_suite.blocks_simulated,
        cf_reorgs = b.chain_finality_suite.reorgs_simulated,
        cf_fin = b.chain_finality_suite.deposits_finalized,
        cf_quar = b.chain_finality_suite.deposits_quarantined_or_reversed,
        cf_dup = b.chain_finality_suite.duplicate_credits_prevented,
        cf_cons = b.chain_finality_suite.ledger_conservation_holds,
        cf_audit = b.chain_finality_suite.audit_chain_valid,
        cf_st = if b.chain_finality_suite.is_green() { "PASS" } else { "FAIL" },
        kl_rot = b.key_lifecycle_suite.epochs_rotated,
        kl_dual = b.key_lifecycle_suite.dual_window_verify_passed,
        kl_ret = b.key_lifecycle_suite.retired_epoch_rejected,
        kl_rev = b.key_lifecycle_suite.revoked_key_rejected,
        kl_act = b.key_lifecycle_suite.active_only_signing_enforced,
        kl_frost = b.key_lifecycle_suite.frost_epoch_rollover_verified,
        kl_st = if b.key_lifecycle_suite.is_green() { "PASS" } else { "FAIL" },
    )
}

fn main() {
    let mut output_dir = PathBuf::from("../reports");
    let mut seed: u64 = 20261214;

    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--output-dir" if i + 1 < args.len() => {
                output_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--seed" if i + 1 < args.len() => {
                seed = args[i + 1].parse().expect("--seed must be a u64");
                i += 2;
            }
            _ => i += 1,
        }
    }

    let wycheproof_ed25519 = run_wycheproof_ed25519();
    let wycheproof_ecdsa_secp256k1 = run_wycheproof_ecdsa_secp256k1();
    let frost_security_suite = run_frost_security_suite(seed);
    let frost_secp256k1_security_suite = run_frost_secp256k1_security_suite(seed);
    let invariant_simulation = run_deterministic_invariant_simulation(seed, 200);
    let matching_engine_suite = run_matching_invariant_suite(seed);
    let chain_finality_suite = run_reorg_finality_suite(seed);
    let key_lifecycle_suite = run_key_lifecycle_suite(seed);

    let all_checks_green = wycheproof_ed25519.is_green()
        && wycheproof_ecdsa_secp256k1.is_green()
        && frost_security_suite.is_green()
        && frost_secp256k1_security_suite.is_green()
        && invariant_simulation.is_green()
        && matching_engine_suite.is_green()
        && chain_finality_suite.is_green()
        && key_lifecycle_suite.is_green();
    let git_dirty_path_count = current_git_dirty_path_count();

    let bundle = EvidenceBundle {
        programme: "GC-EXCHANGE".to_string(),
        sprint_id: "GCEX-001".to_string(),
        generated_at: Utc::now(),
        git_commit: current_git_sha(),
        git_worktree_clean: git_dirty_path_count.map(|count| count == 0),
        git_dirty_path_count,
        seed,
        all_checks_green,
        wycheproof_ed25519,
        wycheproof_ecdsa_secp256k1,
        frost_security_suite,
        frost_secp256k1_security_suite,
        invariant_simulation,
        matching_engine_suite,
        chain_finality_suite,
        key_lifecycle_suite,
    };

    fs::create_dir_all(&output_dir).expect("failed to create output directory");
    let json_path = output_dir.join("gcex-001-evidence.json");
    let md_path = output_dir.join("gcex-001-evidence.md");

    fs::write(
        &json_path,
        serde_json::to_string_pretty(&bundle).expect("serialize evidence JSON"),
    )
    .expect("write evidence JSON");
    fs::write(&md_path, render_markdown(&bundle)).expect("write evidence Markdown");

    println!(
        "Evidence bundle written:\n  - {}\n  - {}\nOverall status: {}",
        json_path.display(),
        md_path.display(),
        if bundle.all_checks_green { "PASS" } else { "FAIL" }
    );

    if !bundle.all_checks_green {
        std::process::exit(1);
    }
}
