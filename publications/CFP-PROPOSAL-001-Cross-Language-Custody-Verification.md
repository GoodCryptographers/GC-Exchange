# CFP-PROPOSAL-001: Cross-Language Custody & Exchange Verification Without Trusting Any Single Library

- **Proposal ID:** `CFP-PROPOSAL-001`
- **Programme Gate:** Days 61–90 Reputation Gate (`GoodCryptographers/GC-Exchange`)
- **Format:** 40-minute technical talk + live terminal demos (adaptable to 30m or 45m slots)
- **Level:** Intermediate to Advanced (Applied Cryptography, Systems Security, Formal Methods)
- **Target Venues:** Real World Crypto (RWC), Black Hat / DEF CON (AppSec / Crypto Village tracks), RustConf, BSides (Security Engineering tracks)
- **Repository Reference:** `GC-Exchange` (commit `febab61`; sanitized audits [`GCEX-AUDIT-001`](../reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md) and [`GCEX-AUDIT-002`](../reports/GCEX-AUDIT-002-Cross-Language-OrderBook-And-Finality-Audit.md))

---

## 1. Talk Title

**When Libraries Agree on Math but Disagree on Reality: Cross-Language Verification for Threshold Custody and Exchange Engines**

*(Alternate Short Title: "Zero Dust, Zero Nonce Reuse: Verifying Exchange & FROST Custody Boundaries Across 4 Languages")*

---

## 2. Abstract (150–250 Words)

Cryptocurrency exchanges and institutional custody systems rarely fail because SHA-256 or elliptic-curve arithmetic breaks. They fail in the seams *between* correct libraries: OpenSSL accepting malleable high-$S$ `secp256k1` DER signatures while Rust's `k256` rejects them; Ed25519 verifiers mixing permissive `verify()` and strict RFC 8032 `verify_strict()`; threshold-signing wrappers reusing RFC 9591 FROST nonces across coordinator retries; multi-language order books rounding a `17 bps` fee differently by one atomic unit; or shallow blockchain reorgs double-crediting unfinalized deposits.

This talk presents an open, reproducible, strictly synthetic laboratory (`GC-Exchange`) built to catch those boundary failures before they ship. Walking through real code in Rust, C11/OpenSSL 3, C++17 (ASan/UBSan), Java 17, ES2022 `BigInt`, PostgreSQL 16, Redis 7, and TLA+, we demonstrate how to combine: (1) cross-library differential testing (`verify_3way_diff.sh` checking byte-for-byte parity across Rust, C++17, and Java 17, plus OpenSSL vs. `k256`/`ed25519-dalek` Wycheproof suites); (2) fail-closed FROST `2-of-3` consume-on-sign wrappers that burn single-use nonces *before* checking coordinator commitments; (3) single-transaction double-entry PostgreSQL settlement with deterministic row locking and multi-replica advisory-locked hash-chained audit outboxes; and (4) lightweight TLA+ specifications (`FrostNonceStateMachine.tla`, `ChainFinalityReorg.tla`) tracing invariants directly to Rust structs and negative tests. Attendees leave with concrete checklists and live demos they can drop into CI immediately—with zero live keys or real funds involved.

---

## 3. Attendee Takeaways

By the end of this 40-minute session, attendees will be able to:

1. **Spot Cross-Library Cryptographic Differentials:** Identify default-behavior mismatches such as OpenSSL `EVP_DigestVerify` accepting BIP-62 high-$S$ `secp256k1` twins where `k256` rejects them, and standardize on `verify_strict` plus canonical domain-separated length-prefixed framing (`GCEX-V1-WITHDRAWAL-INTENT`).
2. **Design Fail-Closed FROST Custody Wrappers:** Implement atomic consume-on-sign nonce retirement (`active_nonces.remove()` + `consumed_sessions.insert()` *before* commitment validation or `round2::sign`) so coordinator retries or tampered commitments cannot recover signing shares.
3. **Eliminate Rounding Drift & Settlement Races:** Build 3-way differential order-book CI pipelines using exact integer-tick arithmetic (`17 bps` floor division boundaries, zero dust) paired with PostgreSQL `ORDER BY account_id FOR UPDATE` locking and transactional outbox relays.
4. **Trace TLA+ Invariants Directly to Production Code:** Translate finite state-machine invariants (`NoNonceReuse`, `CommitmentBindingSafety`, `ExactlyOnceCredit`, `NoFinalizedReorg`, `QuarantineSafety`) straight into unit, property, and chaos tests.

---

## 4. Detailed 40-Minute Talk Outline

| Time | Segment | Technical Content & Artifacts |
| :--- | :--- | :--- |
| `00:00–04:00` | **1. Framing: Failures Live in the Seams** | Synthetic-lab disclaimer; why sound primitives still break in polyglot custody stacks; overview of the `GC-Exchange` 4-language lab architecture ([`GCEX-AUDIT-001`](../reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md), [`GCEX-AUDIT-002`](../reports/GCEX-AUDIT-002-Cross-Language-OrderBook-And-Finality-Audit.md)). |
| `04:00–11:00` | **2. Cryptographic Verification Differentials** | High-$S$ `secp256k1` malleability (`OpenSSL 3.6.5` vs. `k256 0.13.4`); Ed25519 `verify()` vs. `verify_strict` against `150` Wycheproof vectors; `GCEX-V1-WITHDRAWAL-INTENT` length-prefixed framing vs. delimiter collisions (`wd-cross-001` Rust/C11 parity); `OPENSSL_cleanse` & `unsafe_code = "forbid"`. |
| `11:00–19:00` | **3. FROST 2-of-3 State Machine & Demo #2** | Why RFC 9591 crates cannot enforce cross-call nonce retirement for you; walkthrough of `FrostCustodyCluster::round2_sign_participant` consume-on-sign ordering; **Live Demo:** negative tests for nonce replay, cross-session commitment substitution, sub-threshold quorum, and corrupted-share identifiable abort. |
| `19:00–27:00` | **4. 3-Way Order-Book Parity & Demo #1** | Integer-tick pricing, `17 bps` floor-division edges (`588->0`, `589->1`, `1176->1`, `1177->2`), STP `CancelResting` vs. `RejectTaker`, Java `Long.compareUnsigned` `seq` parity, and `quote + fee` rollback edge; **Live Demo:** running `tools/diff-orderbook/verify_3way_diff.sh` (`Rust` vs. `C++17 ASan/UBSan` vs. `Java 17`). |
| `27:00–33:00` | **5. Durable Settlement, Outbox & Replay Safety** | `PostgresLedger::settle_fill_atomic` (single TX, advisory lock `99`, sorted `FOR UPDATE`); `PostgresAuditOutbox::deliver_one` (advisory lock `77`, `XREVRANGE` recovery, residual at-least-once crash window); `api_replay_nonces` storing nonces *only after* `verify_strict`. |
| `33:00–38:00` | **6. Formal Methods with TLA+ & Demo #3** | Mapping `FrostNonceStateMachine.tla` and `ChainFinalityReorg.tla` 1:1 to Rust structs; shallow-reorg quarantine (`QuarantinedOnReorg`) and `DeepReorgRejected`; **Live Demo:** running TLC model checking on `FrostNonceStateMachine.cfg` and `ChainFinalityReorg.cfg`. |
| `38:00–40:00` | **7. CI Takeaways & Q&A** | Turning every boundary pitfall into a CI gate (differential scripts, ASan/UBSan fuzz-smoke drivers, TLC model checks, `git ls-files` hygiene guards). Open Q&A. |

---

## 5. Live Demo Runbook (Pre-Stage & Fallback Plan)

All demos run offline against synthetic data on a local machine (no network access required during the talk).

### Demo 1: 3-Way Cross-Language Order-Book Differential (`Rust / C++17 / Java 17`)

```bash
cd GC-Exchange
bash tools/diff-orderbook/verify_3way_diff.sh
```

- **Expected Output:** `Compared 54 canonical output lines across Rust, C++17 (ASan/UBSan), and Java 17.` followed by `PASS: 3-way Rust / C++17 / Java 17 differential outputs are byte-for-byte identical`.
- **Talking Point:** Show [`tools/diff-orderbook/corpus_orders.txt`](../tools/diff-orderbook/corpus_orders.txt#L26-L36) and line `75-77` (`o_dave_fee_edge`: `14900 <= 14914`, yet `14900 + 25 = 14925 > 14914`) to illustrate exact atomic rollback.
- **Fallback:** Pre-recorded terminal output / asciicast snapshot if live compilation stalls on venue Wi-Fi/battery throttling.

### Demo 2: FROST `2-of-3` Consume-on-Sign Negative Tests & Wycheproof Suite

```bash
cd GC-Exchange/lab
cargo test --offline -p crypto-harness
```

- **Expected Output:** All `7/7` `crypto-harness` tests pass, exercising Wycheproof Ed25519 strict (`150` vectors), `k256` high-$S$ rejection, and both Ed25519 & `secp256k1` `2-of-3` FROST suites (nonce reuse rejection, commitment tampering rejection, corrupted partial share identifiable abort, sub-threshold rejection).
- **Talking Point:** Highlight lines [`frost_signer.rs:279-296`](../lab/crates/crypto-harness/src/frost_signer.rs#L279-L296) showing `active_nonces.remove` + `consumed_sessions.insert` executing *prior* to `signing_package.signing_commitment` equality check.

### Demo 3: TLA+ TLC Model Verification (`H-002`, `H-003`, `H-008`)

```bash
cd GC-Exchange/docs/formal
java -cp /path/to/tla2tools.jar tlc2.TLC -workers auto -config FrostNonceStateMachine.cfg FrostNonceStateMachine.tla
java -cp /path/to/tla2tools.jar tlc2.TLC -workers auto -config ChainFinalityReorg.cfg ChainFinalityReorg.tla
```

- **Expected Output:** Both specs complete with zero invariant violations (`TypeOK`, `NoNonceReuse`, `NoSubThresholdSignature`, `CommitmentBindingSafety`, `ConsumedMonotonicity` for FROST; `TypeOK`, `ExactlyOnceCredit`, `NoFinalizedReorg`, `QuarantineSafety`, `NonNegativeBalances` for chain finality).
- **Pre-Flight Check:** Keep `tla2tools.jar` cached locally and pre-warm Cargo/CMake builds before stepping on stage.

---

## 6. Speaker Bio Placeholder

> **[Speaker Name]** is a security researcher and systems engineer at **GoodCryptographers** focused on applied cryptography, threshold custody state machines, and high-assurance trading infrastructure. Their work combines differential cross-language testing, sanitizer-instrumented fuzzing, and lightweight formal methods (TLA+ and bounded model checking) to verify security invariants in financial and cryptographic software. *(Replace bracketed name, affiliation details, prior talks, and contact/handle links prior to submission.)*

---

## 7. Ethical Boundary & Disclosure Statement

This proposal and all accompanying code, test corpora, and audit reports (`GC-Exchange`) are conducted **100% within an isolated, synthetic research laboratory**. Every cryptographic key, threshold share, API credential, ledger account, order-book event, and blockchain reorganization is generated deterministically from public synthetic seeds (e.g., `20261214`). **No live exchanges, production custody systems, real user funds, or external networks were targeted or tested.** All cryptographic observations documented in [`GCEX-AUDIT-001`](../reports/GCEX-AUDIT-001-Open-Source-Crypto-Differential.md) and [`GCEX-AUDIT-002`](../reports/GCEX-AUDIT-002-Cross-Language-OrderBook-And-Finality-Audit.md) represent **API integration pitfalls, cross-library default-behavior differentials, and wrapper state-machine requirements**—not zero-day CVEs in upstream open-source libraries.
