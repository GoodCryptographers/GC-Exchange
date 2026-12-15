# GCEX-AUDIT-001: Sanitized Open-Source Cryptographic Differential & Custody Boundary Audit

- **Audit ID:** `GCEX-AUDIT-001`
- **Programme / Phase:** `GC-EXCHANGE` (`GoodCryptographers/GC-Exchange`) — Phase 7 (`DAYS_91_180_ROADMAP.md`)
- **Repository Baseline:** Commit `f1e37c7` (evidence bundle anchor [`reports/gcex-001-evidence.json`](gcex-001-evidence.json) generated at `a895c2f`, deterministic seed `20261214`)
- **Scope & Disclosure Classification:** **Public / Sanitized Boundary Analysis.** All findings documented in this report describe **API integration pitfalls, cross-library verification differentials, and wrapper state-machine requirements** observed while evaluating public open-source primitives inside the isolated synthetic laboratory. **None of the items below are zero-day CVEs in upstream crates or OpenSSL.**

> **Research Boundary Notice:** All cryptographic keys, threshold shares, Wycheproof test executions, withdrawal intents, and memory-zeroization probes referenced here were executed exclusively on synthetic data inside isolated local builds (`lab/`, `cryptography/c-openssl-harness/`). No live exchange keys, production custody infrastructure, or external networks were targeted.

---

## 1. Executive Summary

Production exchange and institutional custody pipelines routinely combine cryptographic libraries across multiple languages—for example, C/C++ OpenSSL verification services at ingress or HSM bridges alongside Rust signing/verification engines using `ed25519-dalek`, `k256`, and Zcash Foundation `frost-*` crates. While the underlying mathematical primitives in these libraries are sound, **cross-library verification differentials and stateful wrapper omissions** create high-impact custody risks:

1. **ECDSA `secp256k1` High-$S$ Malleability Differential:** OpenSSL `3.6.5` `EVP_DigestVerify` accepts both canonical low-$S$ ($0 < s \le \lfloor n/2 \rfloor$) and malleable high-$S$ ($s > \lfloor n/2 \rfloor$) DER signatures by default, whereas `k256 0.13.4` (`VerifyingKey::verify`) enforces BIP-62 low-$S$ canonicality by default.
2. **Ed25519 Permissive vs. Strict Verification:** `ed25519-dalek 2.2.0` exposes both cofactored/permissive verification (`verify`) and strict RFC 8032 canonical verification (`verify_strict`); failing to enforce `verify_strict` across API authentication and custody boundaries admits malleable scalars or small-order torsion edge cases captured by Wycheproof's `150`-vector Ed25519 corpus (`88` valid, `62` invalid).
3. **FROST State-Machine Wrapper Requirements:** `frost-ed25519 2.2.0` and `frost-secp256k1 2.2.0` provide RFC 9591 building blocks (`round1::commit`, `round2::sign`, `aggregate`), but callers remain responsible for enforcing atomic consume-on-sign `SigningNonces` retirement, `SessionId` uniqueness, and Round-1 commitment membership validation before `round2::sign`.
4. **Canonical Serialization Ambiguity:** Naive delimiter-separated withdrawal strings permit field-boundary collision attacks (`("ab", "c")` vs. `("a", "bc")`), allowing policy approval digests and threshold-signing payloads to diverge unless domain-separated, length-prefixed canonical encoding (`GCEX-V1-WITHDRAWAL-INTENT`) is enforced across every language boundary.
5. **Secret Key Material Hygiene:** Dead-store elimination by optimizing compilers can elide naive buffer zeroing in C/C++ or unguarded drops in Rust; custody wrappers must combine `zeroize` (`ZeroizeOnDrop` / `unsafe_code = "forbid"`) in Rust with `OPENSSL_cleanse` in C11/C++.

---

## 2. Evaluated Open-Source Components & Exact Versions

Versions below are verified directly against [`lab/Cargo.lock`](../lab/Cargo.lock), [`lab/Cargo.toml`](../lab/Cargo.toml), and the host OpenSSL 3 toolchain linked by [`cryptography/c-openssl-harness/CMakeLists.txt`](../cryptography/c-openssl-harness/CMakeLists.txt).

| Component | Exact Evaluated Version | Language / Role in `GC-Exchange` | Verification Harness / Source |
| :--- | :--- | :--- | :--- |
| `ed25519-dalek` | `2.2.0` (`Cargo.lock`, workspace `2.1`) | Rust Ed25519 strict verification & API request signing | [`wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs), [`auth.rs`](../lab/crates/exchange-api/src/auth.rs) |
| `k256` | `0.13.4` (`Cargo.lock`, workspace `0.13`) | Rust ECDSA `secp256k1` DER verification (BIP-62 low-$S$) | [`wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs) |
| `frost-ed25519` | `2.2.0` (`Cargo.lock`, workspace `2.1`) | Rust RFC 9591 `2-of-3` Ed25519 threshold DKG & signing | [`frost_signer.rs`](../lab/crates/crypto-harness/src/frost_signer.rs) |
| `frost-secp256k1` | `2.2.0` (`Cargo.lock`, workspace `2.2`) | Rust RFC 9591 `2-of-3` `secp256k1` threshold DKG & signing | [`frost_secp256k1_signer.rs`](../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs) |
| `wycheproof` | `0.6.0` (`Cargo.lock`, workspace `0.6`) | Embedded Wycheproof cryptographic test vector corpus | [`wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs) |
| `zeroize` | `1.9.2` (`Cargo.lock`, workspace `1.8`) | Rust secret-memory zeroization (`derive` feature) | [`lab/Cargo.toml`](../lab/Cargo.toml), [`crypto-harness/Cargo.toml`](../lab/crates/crypto-harness/Cargo.toml) |
| `OpenSSL` (`libcrypto`) | `3.6.5` (host `/opt/homebrew/opt/openssl@3`) | C11 differential ECDSA/Ed25519 verifier, SHA-256 & `OPENSSL_cleanse` | [`openssl_differential.c`](../cryptography/c-openssl-harness/src/openssl_differential.c), [`fuzz_openssl_der.c`](../cryptography/c-openssl-harness/fuzz/fuzz_openssl_der.c) |

---

## 3. Differential Findings & Integration Footguns

> **Classification Note:** Every finding below is a **documented API/wrapper boundary pitfall** arising from default behavior differences or caller state-machine responsibilities—not an upstream vulnerability or zero-day CVE in `ed25519-dalek`, `k256`, `frost-*`, or OpenSSL.

### Finding 1 (`GCEX-01` / `H-001`): ECDSA `secp256k1` High-$S$ Malleability Differential (`OpenSSL 3.6.5` vs. `k256 0.13.4`)

- **Boundary:** C11/OpenSSL 3 `EVP_DigestVerify` $\leftrightarrow$ Rust `k256::ecdsa::VerifyingKey::verify`.
- **Observed Behavior:**
  - Standard mathematical ECDSA over `secp256k1` (order $n$) accepts both $(r, s)$ and $(r, n - s)$ for the same digest and public key. Wycheproof's generic `EcdsaSecp256k1Sha256` suite (`463` vectors: `164` valid, `299` invalid) also classifies high-$S$ signatures as `Valid`.
  - In [`openssl_differential.c`](../cryptography/c-openssl-harness/src/openssl_differential.c#L314-L429) (`test_secp256k1_high_s_differential`), constructing the algebraic twin $(r, n - s)$ via `EC_GROUP_get_order` and `BN_mod_sub` confirms that OpenSSL `3.6.5` `EVP_DigestVerify` (`evp_verify_ecdsa_sha256`) returns `1` (valid) for **both** the low-$S$ signature ($s \le \lfloor n/2 \rfloor$) and the high-$S$ twin ($s > \lfloor n/2 \rfloor$).
  - Conversely, `k256 0.13.4` enforces **BIP-62 low-$S$ canonicality** inside `VerifyingKey::verify`, rejecting high-$S$ Wycheproof vectors unless explicitly transformed via `sig.normalize_s()`. This differential is verified in [`wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs#L123-L229) (`k256_strict_mode_rejects_high_s_malleable_wycheproof_vector`).
- **Custody / Exchange Impact:** If an OpenSSL-backed gateway or audit service keys deduplication caches or transaction receipts by raw signature bytes/hash while a Rust `k256` custody service rejects high-$S$ encodings (or vice versa), an adversary with a valid signature can forge an alternate valid DER twin $(r, n - s)$ to cause signature-hash malleability, replay-cache bypass, or split-brain acceptance across microservices.
- **Remediation Pattern:**
  1. Enforce strict canonical DER round-tripping (`d2i_ECDSA_SIG` $\to$ `i2d_ECDSA_SIG` exact byte equality, zero trailing bytes) and explicit low-$S$ bounds ($0 < r < n$ and $0 < s \le \lfloor n/2 \rfloor$ via `BN_rshift1` + `BN_cmp`) in OpenSSL wrappers, as implemented in [`verify_secp256k1_bip62_low_s`](../cryptography/c-openssl-harness/src/openssl_differential.c#L243-L309).
  2. Never use raw signature bytes as a primary idempotency or replay key; bind replay protection to canonical message digests and `(account_id, nonce)` or `(key_id, nonce)`.
  3. Continuously fuzz DER decoding and low-$S$ parity via [`fuzz_secp256k1_der_bip62`](../cryptography/c-openssl-harness/fuzz/fuzz_openssl_der.c#L115-L181).

### Finding 2 (`GCEX-01` / `H-001`): Ed25519 Permissive vs. `verify_strict` on Wycheproof Malleable & Small-Order Vectors

- **Boundary:** Ed25519 wire-signature verification in HTTP ingress authentication (`exchange-api`) and cryptographic test harnesses (`crypto-harness`).
- **Observed Behavior:**
  - `ed25519-dalek 2.2.0` provides `VerifyingKey::verify` (permissive/cofactored verification) alongside `VerifyingKey::verify_strict`, which enforces RFC 8032 canonical scalar bounds ($0 \le S < \ell$), canonical point decoding, and rejection of small-order torsion components.
  - Executing the full `wycheproof 0.6.0` Ed25519 suite (`wycheproof-ed25519-strict`) against `VerifyingKey::verify_strict` in [`run_wycheproof_ed25519`](../lab/crates/crypto-harness/src/wycheproof_runner.rs#L30-L96) evaluates **`150` vectors**: **`88` valid passed**, **`62` invalid rejected**, `0` acceptable, `0` failures.
- **Custody / Exchange Impact:** Calling permissive `verify()` in one component while another component or downstream verifier expects RFC 8032 strictness allows signature malleability ($S + k\ell$ or small-order point perturbations) and cross-verifier disagreement. Furthermore, recording `(key_id, nonce)` into a replay cache *before* strict signature verification lets an unauthenticated attacker poison future nonces for legitimate API keys.
- **Remediation Pattern:**
  1. Standardize on `VerifyingKey::verify_strict` at all trust boundaries, as enforced in [`ApiAuthGuard::verify_http_request_at`](../lab/crates/exchange-api/src/auth.rs#L324-L327) and [`wycheproof_runner.rs`](../lab/crates/crypto-harness/src/wycheproof_runner.rs#L56-L58).
  2. Commit `(key_id, nonce)` into the bounded replay cache **only after** `verify_strict` succeeds ([`auth.rs`](../lab/crates/exchange-api/src/auth.rs#L329-L342)).
  3. Re-run `wycheproof_ed25519_all_vectors_pass` on every dependency bump.

### Finding 3 (`GCEX-02` / `H-002`, `H-003`): FROST State-Machine Wrapper Requirements (`SigningNonces` & Commitment Validation)

- **Boundary:** Untrusted coordinator $\leftrightarrow$ threshold signer participants (`frost-ed25519 2.2.0` and `frost-secp256k1 2.2.0`).
- **Observed Behavior:**
  - The upstream FROST crates correctly implement RFC 9591 DKG (`dkg::part1`/`part2`/`part3`), `round1::commit`, `round2::sign`, and `frost::aggregate` identifiable abort. However, `round2::sign` takes `&SigningNonces` by immutable reference, leaving **cross-call nonce lifecycle management, session-ID uniqueness, and participant-local commitment checks** to the host custody wrapper.
  - If a wrapper persists or reloads `SigningNonces` across coordinator retries (or allows the same `SessionId` to re-enter Round 1), signing two distinct `SigningPackage` messages with the same $(d_i, e_i)$ nonce pair exposes the participant's long-term signing share. Similarly, if a signer signs without confirming that `signing_package.signing_commitment(&participant)` matches its own Round-1 commitment, a malicious coordinator can substitute commitments from another session.
- **Custody / Exchange Impact:** Nonce reuse breaks threshold unforgeability and enables secret-share recovery; missing commitment checks enable cross-session commitment substitution; and sub-threshold aggregation without explicit quorum guards weakens defense-in-depth.
- **Remediation Pattern (Verified in `FrostCustodyCluster` & `FrostSecp256k1Cluster`):**
  1. **Consume-on-Sign Before Any Check:** In [`FrostCustodyCluster::round2_sign_participant`](../lab/crates/crypto-harness/src/frost_signer.rs#L242-L271) and [`FrostSecp256k1Cluster::round2_sign_participant`](../lab/crates/crypto-harness/src/frost_secp256k1_signer.rs#L188-L216), atomically `remove` `(nonces, expected_comm)` from `active_nonces` and permanently insert `session_id` into `consumed_sessions` **before** validating `SigningPackage` or invoking `frost::round2::sign`. Even if commitment verification fails, the nonce is permanently burned.
  2. **Session-ID & Quorum Guards:** Reject duplicate or previously consumed sessions in `round1_commit` (`FrostError::DuplicateSessionId`) and enforce `signers.len() >= min_signers` (`FrostError::SubThreshold`) in both Round 1 and `aggregate_and_verify`.
  3. **Local Commitment Verification:** Assert `signing_package.signing_commitment(&participant) == Some(expected_comm)` prior to `frost::round2::sign`, and verify `pubkey_package.verifying_key().verify(...)` after `frost::aggregate`.

### Finding 4 (`GCEX-03` / `H-009`): Canonical Serialization Ambiguity Across Language Boundaries

- **Boundary:** Policy authorization engine (`signing-policy`) $\leftrightarrow$ threshold signers / C11 OpenSSL verifier (`c-openssl-harness`).
- **Observed Behavior:**
  - Concatenating variable-length fields with fixed delimiters (e.g., `|` or `:`) or omitting a versioned domain separator enables delimiter-injection collisions where two distinct intents—such as `(intent_id="ab", account_id="c")` and `(intent_id="a", account_id="bc")`—hash to the same digest.
  - Furthermore, mismatched integer widths or endianness between Rust (`i128` / `u64`) and C11/C++ (`int64_t` / `__int128`) silently produce diverging digests across services.
- **Custody / Exchange Impact:** A policy quorum can approve an innocent withdrawal intent while a downstream signer signs a colliding malicious intent under the exact same SHA-256 digest, breaking the 1-to-1 intent-to-signature bijection (`INV-04`).
- **Remediation Pattern:**
  1. Prefix every serialized payload with an explicit domain tag (`"GCEX-V1-WITHDRAWAL-INTENT"`), encode every variable-length string with a `u32` big-endian length prefix (`write_len_prefixed` in [`signing-policy/src/lib.rs`](../lab/crates/signing-policy/src/lib.rs#L36-L67); `buf_append_len_prefixed_cstr` in [`openssl_differential.c`](../cryptography/c-openssl-harness/src/openssl_differential.c#L118-L124)), and serialize fixed-width integers in canonical big-endian (`i128::to_be_bytes`, `u64::to_be_bytes`).
  2. Verify cross-language byte-for-byte parity using deterministic vectors: vector `wd-cross-001` (`user_alice`, `SYN_BTC`, `200000`, `syn_addr_vault_1`, `nonce = 1`) produces the identical `110`-byte frame and SHA-256 digest `771e8b30c9501be3f9b4920199d316bfcc9c13dbec1457c1813554d3835fd730` in both Rust and C11 ([`test_canonical_withdrawal_intent_digest`](../cryptography/c-openssl-harness/src/openssl_differential.c#L465-L517)).
  3. Continuously test boundary shifts (`("ab", "c")` vs. `("a", "bc")`, NUL bytes, UTF-8) via [`fuzz_canonical_intent_serialization_no_panics_and_bijective`](../lab/crates/invariant-checker/tests/fuzz_corpus.rs#L96-L165), [`fuzz_withdrawal_intent_framing`](../cryptography/c-openssl-harness/fuzz/fuzz_openssl_der.c#L187-L286), and bounded symbolic proof [`prove_canonical_bytes_domain_prefix_and_bijection`](../lab/crates/signing-policy/src/kani_proofs.rs#L71-L88).

### Finding 5 (`GCEX-08`): Secret Key Material Hygiene & Dead-Store Elimination

- **Boundary:** In-memory key and buffer lifecycles across Rust custody crates and C11 OpenSSL wrappers.
- **Observed Behavior:**
  - In C/C++, standard `memset` calls on stack or heap buffers right before `free` or function return are routinely removed by compiler dead-store elimination. In Rust, wrapping raw byte keys without `ZeroizeOnDrop` leaves key material in deallocated heap pages or stack frames.
- **Custody / Exchange Impact:** Local crash dumps, core files, or heap-use-after-free bugs in non-memory-safe FFI boundaries can leak private signing shares or nonces.
- **Remediation Pattern:**
  1. Enforce `unsafe_code = "forbid"` at the Cargo workspace level ([`lab/Cargo.toml`](../lab/Cargo.toml#L21-L22)) and rely on audited `zeroize` (`1.9.2` locked in `lab/Cargo.lock`, workspace dependency in `crypto-harness`) inside upstream `ed25519-dalek`, `k256`, and `frost-*` types.
  2. In C11/C++ components, scrub all dynamic and stack secret buffers with `OPENSSL_cleanse` prior to `free`/`return` and compile with `-Wall -Wextra -Werror -fsanitize=address,undefined`, as verified by [`test_key_zeroization`](../cryptography/c-openssl-harness/src/openssl_differential.c#L522-L546) (volatile readback check confirming `0x00` across a 32-byte synthetic key) and [`fuzz_buf_free`](../cryptography/c-openssl-harness/fuzz/fuzz_openssl_der.c#L22-L30).
  3. *Scope Note:* `crypto-harness` currently exposes `zeroize` as a workspace dependency and delegates nonce/key scrubbing to upstream crate destructors (`SigningNonces`, `KeyPackage`); adding explicit `Zeroizing<Vec<u8>>` wrappers around serialized signature/share byte buffers at FFI or RPC boundaries is recommended if external transports are added.

---

## 4. Verification Matrix & Reproducible Commands

All commands below were executed on this host against the repository state at commit `f1e37c7` (without modifying `lab/` or `reports/gcex-001-evidence.*`).

| Suite / Artifact | Command | Observed Result |
| :--- | :--- | :--- |
| Rust workspace (all 8 crates, offline) | `cd lab && cargo test --offline --workspace` | **44 passed, 0 failed, 4 ignored** (`crypto-harness`: 7/7; `invariant-checker` unit + `concurrent_stress` + `fuzz_corpus`: 9/9; `ledger`: 2 passed + 4 Docker `#[ignore]`d; `matching-engine`: 11/11; `exchange-api`: 9/9; `chain-finality`: 4/4; `signing-policy`: 2/2) |
| C11 OpenSSL `3.6.5` differential harness (ASan + UBSan) | `ctest --test-dir cryptography/c-openssl-harness/build --output-on-failure` | **1/1 CTest passed** (`test_openssl_differential`: Ed25519, `secp256k1` high-$S$ differential, `wd-cross-001` canonical digest, `OPENSSL_cleanse` zeroization) |
| Deterministic evidence generator (`seed = 20261214`) | `cd lab && cargo run --offline -p evidence-reporter -- --output-dir ../reports --seed 20261214` | Regenerates [`reports/gcex-001-evidence.json`](gcex-001-evidence.json) and [`reports/gcex-001-evidence.md`](gcex-001-evidence.md) (baseline `a895c2f` shows `PASS (ALL GREEN)`, `wycheproof-ed25519-strict`: `150` (`88`/`62`), `wycheproof-ecdsa-secp256k1-sha256`: `463` (`164`/`299`), both `2-of-3` FROST suites all `true`) |

### Rebuilding the C11 OpenSSL 3 Harness from Scratch

```bash
# macOS (Homebrew OpenSSL 3; omit -DOPENSSL_ROOT_DIR on Linux with libssl-dev)
cmake -S cryptography/c-openssl-harness -B cryptography/c-openssl-harness/build \
  -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build cryptography/c-openssl-harness/build
ctest --test-dir cryptography/c-openssl-harness/build --output-on-failure
```
