# C11 OpenSSL 3 Differential Crypto Harness (`GCEX-01` / `GCEX-03` / `GCEX-08`)

Standalone C11 differential verification harness built against OpenSSL 3 (`libcrypto`) with `-Wall -Wextra -Werror` and Address/UndefinedBehavior Sanitizers (`-fsanitize=address,undefined`).

## What It Verifies

1. **Ed25519 Verification (`GCEX-01` / `H-001`):**
   Generates an ephemeral `EVP_PKEY_ED25519` keypair via OpenSSL 3 EVP APIs, signs a synthetic payload with `EVP_DigestSign`, and verifies that valid signatures pass while mutated messages, mutated signature bytes, and truncated signatures fail.
2. **secp256k1 ECDSA & BIP-62 High-S Malleability Differential (`GCEX-01` / `H-001`):**
   Generates an ephemeral `secp256k1` keypair via `EVP_PKEY_Q_keygen`, signs a SHA-256 digest into DER, extracts `(r, s)` with `d2i_ECDSA_SIG`, and computes the ECDSA malleable twin `(r, n - s)` via `EC_GROUP_get_order` and `BN_mod_sub`.
   - **Differential Finding:** OpenSSL's `EVP_DigestVerify` accepts **both** the canonical low-$S$ ($s \le n/2$) and malleable high-$S$ ($s > n/2$) DER signatures by default, whereas Rust `k256` (`ecdsa::Signature`) enforces BIP-62 low-$S$ normalization and rejects high-$S$ signatures.
   - An explicit BIP-62 guard (`verify_secp256k1_bip62_low_s`) enforces canonical DER round-tripping and $0 < s \le \lfloor n/2 \rfloor$ (via `BN_rshift1` and `BN_cmp`), rejecting the high-$S$ twin to match `k256`.
3. **Cross-Language Canonical `WithdrawalIntent` Digest (`GCEX-03` / `H-009`):**
   Implements the exact `"GCEX-V1-WITHDRAWAL-INTENT"` domain-separated, `u32be`-length-prefixed, `i128be` / `u64be` serialization from `lab/crates/signing-policy/src/lib.rs`, verifies the SHA-256 digest `771e8b30c9501be3f9b4920199d316bfcc9c13dbec1457c1813554d3835fd730` for the synthetic cross-language vector (`wd-cross-001`), and confirms `("ab", "c")` vs `("a", "bc")` remain distinct.
4. **Key Zeroization (`GCEX-08`):**
   Populates a synthetic 32-byte key buffer, clears it with `OPENSSL_cleanse`, and verifies every byte is `0x00` under ASan/UBSan.

## Build & Test

### macOS (Homebrew OpenSSL 3)

```bash
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3
cmake --build build
ctest --test-dir build --output-on-failure
```

### Ubuntu / Debian Linux (`libssl-dev`)

```bash
sudo apt-get update && sudo apt-get install -y cmake build-essential libssl-dev
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```
