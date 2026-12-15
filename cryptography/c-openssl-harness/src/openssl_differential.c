#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK_RET(cond, msg)                                                   \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            ERR_print_errors_fp(stderr);                                       \
            return false;                                                      \
        }                                                                      \
    } while (0)

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));  \
            ERR_print_errors_fp(stderr);                                       \
            goto cleanup;                                                      \
        }                                                                      \
    } while (0)

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} ByteBuf;

static void buf_free(ByteBuf *buf) {
    if (buf != NULL && buf->data != NULL) {
        OPENSSL_cleanse(buf->data, buf->cap);
        free(buf->data);
        buf->data = NULL;
        buf->len = 0;
        buf->cap = 0;
    }
}

static bool buf_reserve(ByteBuf *buf, size_t extra) {
    if (extra > SIZE_MAX - buf->len) {
        return false;
    }
    size_t needed = buf->len + extra;
    if (needed <= buf->cap) {
        return true;
    }
    size_t new_cap = buf->cap == 0 ? 128 : buf->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            return false;
        }
        new_cap *= 2;
    }
    uint8_t *new_data = realloc(buf->data, new_cap);
    if (new_data == NULL) {
        return false;
    }
    buf->data = new_data;
    buf->cap = new_cap;
    return true;
}

static bool buf_append_bytes(ByteBuf *buf, const void *src, size_t len) {
    if (!buf_reserve(buf, len)) {
        return false;
    }
    if (len > 0) {
        memcpy(buf->data + buf->len, src, len);
        buf->len += len;
    }
    return true;
}

static bool buf_append_u32_be(ByteBuf *buf, uint32_t v) {
    uint8_t be[4] = {
        (uint8_t)((v >> 24) & 0xffu),
        (uint8_t)((v >> 16) & 0xffu),
        (uint8_t)((v >> 8) & 0xffu),
        (uint8_t)(v & 0xffu),
    };
    return buf_append_bytes(buf, be, sizeof(be));
}

static bool buf_append_u64_be(ByteBuf *buf, uint64_t v) {
    uint8_t be[8] = {
        (uint8_t)((v >> 56) & 0xffu),
        (uint8_t)((v >> 48) & 0xffu),
        (uint8_t)((v >> 40) & 0xffu),
        (uint8_t)((v >> 32) & 0xffu),
        (uint8_t)((v >> 24) & 0xffu),
        (uint8_t)((v >> 16) & 0xffu),
        (uint8_t)((v >> 8) & 0xffu),
        (uint8_t)(v & 0xffu),
    };
    return buf_append_bytes(buf, be, sizeof(be));
}

static bool buf_append_i128_be_from_i64(ByteBuf *buf, int64_t v) {
    uint8_t fill = v < 0 ? 0xffu : 0x00u;
    uint8_t hi[8];
    memset(hi, fill, sizeof(hi));
    if (!buf_append_bytes(buf, hi, sizeof(hi))) {
        return false;
    }
    return buf_append_u64_be(buf, (uint64_t)v);
}

static bool buf_append_len_prefixed_cstr(ByteBuf *buf, const char *s) {
    size_t len = strlen(s);
    if (len > UINT32_MAX) {
        return false;
    }
    return buf_append_u32_be(buf, (uint32_t)len) && buf_append_bytes(buf, s, len);
}

static void bytes_to_hex(const uint8_t *in, size_t len, char *out_hex) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i * 2] = kHex[(in[i] >> 4) & 0x0fu];
        out_hex[i * 2 + 1] = kHex[in[i] & 0x0fu];
    }
    out_hex[len * 2] = '\0';
}

/*
 * Test 1 (GCEX-01 / H-001): OpenSSL 3 Ed25519 sign & verify edge cases.
 */
static bool test_ed25519_differential(void) {
    bool ok = false;
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *sctx = NULL;
    EVP_MD_CTX *vctx = NULL;

    const uint8_t msg[] = "GCEX-01-ED25519-SYNTHETIC-PAYLOAD";
    const size_t msg_len = sizeof(msg) - 1;
    uint8_t mut_msg[sizeof(msg) - 1];
    uint8_t sig[64];
    uint8_t mut_sig[64];
    size_t sig_len = sizeof(sig);

    kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    CHECK(kctx != NULL, "EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519) failed");
    CHECK(EVP_PKEY_keygen_init(kctx) == 1, "Ed25519 keygen_init failed");
    CHECK(EVP_PKEY_keygen(kctx, &pkey) == 1 && pkey != NULL, "Ed25519 keygen failed");

    sctx = EVP_MD_CTX_new();
    CHECK(sctx != NULL, "EVP_MD_CTX_new (sign) failed");
    CHECK(EVP_DigestSignInit(sctx, NULL, NULL, NULL, pkey) == 1,
          "Ed25519 EVP_DigestSignInit failed");
    CHECK(EVP_DigestSign(sctx, sig, &sig_len, msg, msg_len) == 1,
          "Ed25519 EVP_DigestSign failed");
    CHECK(sig_len == 64, "Ed25519 signature must be 64 bytes");

    /* 1a. Valid signature passes */
    vctx = EVP_MD_CTX_new();
    CHECK(vctx != NULL, "EVP_MD_CTX_new (verify valid) failed");
    CHECK(EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, pkey) == 1,
          "Ed25519 EVP_DigestVerifyInit failed");
    CHECK(EVP_DigestVerify(vctx, sig, sig_len, msg, msg_len) == 1,
          "Valid Ed25519 signature must verify");
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* 1b. Mutated message fails */
    memcpy(mut_msg, msg, msg_len);
    mut_msg[0] ^= 0x01u;
    vctx = EVP_MD_CTX_new();
    CHECK(vctx != NULL, "EVP_MD_CTX_new (verify mutated msg) failed");
    CHECK(EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, pkey) == 1,
          "Ed25519 EVP_DigestVerifyInit (mutated msg) failed");
    CHECK(EVP_DigestVerify(vctx, sig, sig_len, mut_msg, msg_len) != 1,
          "Ed25519 must reject mutated message");
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* 1c. Mutated signature byte fails */
    memcpy(mut_sig, sig, sig_len);
    mut_sig[31] ^= 0x80u;
    vctx = EVP_MD_CTX_new();
    CHECK(vctx != NULL, "EVP_MD_CTX_new (verify mutated sig) failed");
    CHECK(EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, pkey) == 1,
          "Ed25519 EVP_DigestVerifyInit (mutated sig) failed");
    CHECK(EVP_DigestVerify(vctx, mut_sig, sig_len, msg, msg_len) != 1,
          "Ed25519 must reject mutated signature");
    EVP_MD_CTX_free(vctx);
    vctx = NULL;

    /* 1d. Truncated signature fails */
    vctx = EVP_MD_CTX_new();
    CHECK(vctx != NULL, "EVP_MD_CTX_new (verify truncated sig) failed");
    CHECK(EVP_DigestVerifyInit(vctx, NULL, NULL, NULL, pkey) == 1,
          "Ed25519 EVP_DigestVerifyInit (truncated sig) failed");
    CHECK(EVP_DigestVerify(vctx, sig, sig_len - 1, msg, msg_len) != 1,
          "Ed25519 must reject truncated signature");
    ERR_clear_error();

    printf("[PASS] Test 1 (GCEX-01 / H-001): Ed25519 valid pass, mutated/truncated fail\n");
    ok = true;

cleanup:
    EVP_MD_CTX_free(vctx);
    EVP_MD_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    return ok;
}

static bool evp_verify_ecdsa_sha256(EVP_PKEY *pkey,
                                    const uint8_t *msg,
                                    size_t msg_len,
                                    const uint8_t *der_sig,
                                    size_t der_len) {
    EVP_MD_CTX *vctx = EVP_MD_CTX_new();
    if (vctx == NULL) {
        return false;
    }
    int rc = 0;
    if (EVP_DigestVerifyInit(vctx, NULL, EVP_sha256(), NULL, pkey) == 1) {
        rc = EVP_DigestVerify(vctx, der_sig, der_len, msg, msg_len);
    }
    EVP_MD_CTX_free(vctx);
    ERR_clear_error();
    return rc == 1;
}

/*
 * Explicit BIP-62 canonical low-S verifier matching Rust k256 behavior:
 *   1. OpenSSL EVP_DigestVerify succeeds over SHA-256(msg).
 *   2. DER parses cleanly with no trailing bytes and canonical re-encoding.
 *   3. 0 < r < order and 0 < s <= order / 2.
 */
static bool verify_secp256k1_bip62_low_s(EVP_PKEY *pkey,
                                         const EC_GROUP *group,
                                         const uint8_t *msg,
                                         size_t msg_len,
                                         const uint8_t *der_sig,
                                         size_t der_len) {
    if (!evp_verify_ecdsa_sha256(pkey, msg, msg_len, der_sig, der_len)) {
        return false;
    }

    const unsigned char *p = der_sig;
    ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
    if (sig == NULL) {
        return false;
    }

    bool valid = false;
    BN_CTX *bn_ctx = BN_CTX_new();
    BIGNUM *order = BN_new();
    BIGNUM *half_order = BN_new();
    unsigned char *canonical_der = NULL;

    if (bn_ctx == NULL || order == NULL || half_order == NULL) {
        goto done;
    }
    if ((size_t)(p - der_sig) != der_len) {
        goto done;
    }

    /* Enforce strict DER canonical encoding round-trip */
    int canonical_len = i2d_ECDSA_SIG(sig, &canonical_der);
    if (canonical_len <= 0 || (size_t)canonical_len != der_len ||
        memcmp(canonical_der, der_sig, der_len) != 0) {
        goto done;
    }

    if (EC_GROUP_get_order(group, order, bn_ctx) != 1) {
        goto done;
    }
    if (BN_rshift1(half_order, order) != 1) {
        goto done;
    }

    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(sig, &r, &s);
    if (r == NULL || s == NULL) {
        goto done;
    }

    if (BN_is_zero(r) || BN_is_negative(r) || BN_cmp(r, order) >= 0) {
        goto done;
    }
    if (BN_is_zero(s) || BN_is_negative(s) || BN_cmp(s, half_order) > 0) {
        goto done;
    }

    valid = true;

done:
    OPENSSL_free(canonical_der);
    BN_free(half_order);
    BN_free(order);
    BN_CTX_free(bn_ctx);
    ECDSA_SIG_free(sig);
    return valid;
}

/*
 * Test 2 (GCEX-01 / H-001): secp256k1 ECDSA & BIP-62 high-S malleability differential.
 */
static bool test_secp256k1_high_s_differential(void) {
    bool ok = false;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *sctx = NULL;
    EC_GROUP *group = NULL;
    BN_CTX *bn_ctx = NULL;
    BIGNUM *order = NULL;
    BIGNUM *half_order = NULL;
    BIGNUM *twin_s = NULL;
    BIGNUM *twin_r = NULL;
    ECDSA_SIG *orig_sig = NULL;
    ECDSA_SIG *twin_sig = NULL;
    unsigned char *orig_der = NULL;
    unsigned char *twin_der = NULL;

    const uint8_t msg[] = "GCEX-01-SECP256K1-BIP62-DIFFERENTIAL";
    const size_t msg_len = sizeof(msg) - 1;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "secp256k1");
    CHECK(pkey != NULL, "EVP_PKEY_Q_keygen(EC, secp256k1) failed");

    char group_name[64];
    size_t gname_len = 0;
    CHECK(EVP_PKEY_get_group_name(pkey, group_name, sizeof(group_name), &gname_len) == 1,
          "EVP_PKEY_get_group_name failed");
    CHECK(strcmp(group_name, "secp256k1") == 0, "Expected secp256k1 group name");

    sctx = EVP_MD_CTX_new();
    CHECK(sctx != NULL, "EVP_MD_CTX_new failed");
    CHECK(EVP_DigestSignInit(sctx, NULL, EVP_sha256(), NULL, pkey) == 1,
          "secp256k1 EVP_DigestSignInit failed");

    size_t orig_len = 0;
    CHECK(EVP_DigestSign(sctx, NULL, &orig_len, msg, msg_len) == 1 && orig_len > 0,
          "secp256k1 EVP_DigestSign size query failed");
    orig_der = OPENSSL_malloc(orig_len);
    CHECK(orig_der != NULL, "OPENSSL_malloc(orig_der) failed");
    CHECK(EVP_DigestSign(sctx, orig_der, &orig_len, msg, msg_len) == 1,
          "secp256k1 EVP_DigestSign failed");

    const unsigned char *p = orig_der;
    orig_sig = d2i_ECDSA_SIG(NULL, &p, (long)orig_len);
    CHECK(orig_sig != NULL && (size_t)(p - orig_der) == orig_len,
          "d2i_ECDSA_SIG(orig) failed");

    group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    CHECK(group != NULL, "EC_GROUP_new_by_curve_name(NID_secp256k1) failed");
    bn_ctx = BN_CTX_new();
    order = BN_new();
    half_order = BN_new();
    twin_s = BN_new();
    CHECK(bn_ctx != NULL && order != NULL && half_order != NULL && twin_s != NULL,
          "BIGNUM allocation failed");

    CHECK(EC_GROUP_get_order(group, order, bn_ctx) == 1, "EC_GROUP_get_order failed");
    CHECK(BN_rshift1(half_order, order) == 1, "BN_rshift1(order) failed");

    const BIGNUM *orig_r = NULL;
    const BIGNUM *orig_s = NULL;
    ECDSA_SIG_get0(orig_sig, &orig_r, &orig_s);
    CHECK(orig_r != NULL && orig_s != NULL, "ECDSA_SIG_get0 failed");
    CHECK(BN_mod_sub(twin_s, order, orig_s, order, bn_ctx) == 1,
          "BN_mod_sub(order - s) failed");

    twin_r = BN_dup(orig_r);
    CHECK(twin_r != NULL, "BN_dup(orig_r) failed");
    twin_sig = ECDSA_SIG_new();
    CHECK(twin_sig != NULL, "ECDSA_SIG_new(twin) failed");
    CHECK(ECDSA_SIG_set0(twin_sig, twin_r, twin_s) == 1, "ECDSA_SIG_set0(twin) failed");
    /* Ownership transferred to twin_sig on success */
    twin_r = NULL;
    twin_s = NULL;

    int twin_len_int = i2d_ECDSA_SIG(twin_sig, &twin_der);
    CHECK(twin_len_int > 0 && twin_der != NULL, "i2d_ECDSA_SIG(twin) failed");
    size_t twin_len = (size_t)twin_len_int;

    /* Identify which of (orig, twin) is low-S vs high-S; since secp256k1 order is odd
     * and 0 < s < order, exactly one is <= order/2 and the other is > order/2. */
    bool orig_is_low_s = (BN_cmp(orig_s, half_order) <= 0);
    const uint8_t *low_s_der = orig_is_low_s ? orig_der : twin_der;
    size_t low_s_len = orig_is_low_s ? orig_len : twin_len;
    const uint8_t *high_s_der = orig_is_low_s ? twin_der : orig_der;
    size_t high_s_len = orig_is_low_s ? twin_len : orig_len;

    /* Differential Finding 1: OpenSSL EVP_DigestVerify accepts BOTH low-S and high-S! */
    CHECK(evp_verify_ecdsa_sha256(pkey, msg, msg_len, low_s_der, low_s_len),
          "OpenSSL default EVP_DigestVerify should accept low-S signature");
    CHECK(evp_verify_ecdsa_sha256(pkey, msg, msg_len, high_s_der, high_s_len),
          "OpenSSL default EVP_DigestVerify accepts high-S malleable twin by default");

    /* Differential Finding 2: Explicit BIP-62 check matches Rust k256 strict behavior */
    CHECK(verify_secp256k1_bip62_low_s(pkey, group, msg, msg_len, low_s_der, low_s_len),
          "BIP-62 strict verifier must accept low-S signature");
    CHECK(!verify_secp256k1_bip62_low_s(pkey, group, msg, msg_len, high_s_der, high_s_len),
          "BIP-62 strict verifier must reject high-S malleable twin");

    printf("[PASS] Test 2 (GCEX-01 / H-001): OpenSSL default accepts high-S twin, "
           "BIP-62 strict check rejects high-S (matching k256)\n");
    ok = true;

cleanup:
    OPENSSL_free(twin_der);
    OPENSSL_free(orig_der);
    ECDSA_SIG_free(twin_sig);
    ECDSA_SIG_free(orig_sig);
    BN_free(twin_r);
    BN_free(twin_s);
    BN_free(half_order);
    BN_free(order);
    BN_CTX_free(bn_ctx);
    EC_GROUP_free(group);
    EVP_MD_CTX_free(sctx);
    EVP_PKEY_free(pkey);
    return ok;
}

static bool encode_withdrawal_intent(ByteBuf *out,
                                     const char *intent_id,
                                     const char *account_id,
                                     const char *asset,
                                     int64_t amount_atomic,
                                     const char *destination,
                                     uint64_t nonce) {
    static const char kDomain[] = "GCEX-V1-WITHDRAWAL-INTENT";
    return buf_append_bytes(out, kDomain, sizeof(kDomain) - 1) &&
           buf_append_len_prefixed_cstr(out, intent_id) &&
           buf_append_len_prefixed_cstr(out, account_id) &&
           buf_append_len_prefixed_cstr(out, asset) &&
           buf_append_i128_be_from_i64(out, amount_atomic) &&
           buf_append_len_prefixed_cstr(out, destination) &&
           buf_append_u64_be(out, nonce);
}

static bool sha256_digest(const uint8_t *data, size_t len, uint8_t out_digest[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return false;
    }
    unsigned int out_len = 0;
    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1) &&
              (EVP_DigestUpdate(ctx, data, len) == 1) &&
              (EVP_DigestFinal_ex(ctx, out_digest, &out_len) == 1) &&
              (out_len == 32);
    EVP_MD_CTX_free(ctx);
    return ok;
}

/*
 * Test 3 (GCEX-03 / H-009): Cross-language canonical WithdrawalIntent digest.
 */
static bool test_canonical_withdrawal_intent_digest(void) {
    static const char kExpectedHex[] =
        "771e8b30c9501be3f9b4920199d316bfcc9c13dbec1457c1813554d3835fd730";

    bool ok = false;
    ByteBuf buf = {0};
    ByteBuf col_a = {0};
    ByteBuf col_b = {0};

    CHECK(encode_withdrawal_intent(&buf,
                                   "wd-cross-001",
                                   "user_alice",
                                   "SYN_BTC",
                                   200000,
                                   "syn_addr_vault_1",
                                   1),
          "Failed to encode canonical WithdrawalIntent");
    CHECK(buf.len == 110, "Unexpected canonical byte length");

    uint8_t digest[32];
    CHECK(sha256_digest(buf.data, buf.len, digest), "SHA-256 digest failed");

    char actual_hex[65];
    bytes_to_hex(digest, sizeof(digest), actual_hex);
    CHECK(strcmp(actual_hex, kExpectedHex) == 0,
          "Canonical WithdrawalIntent SHA-256 digest mismatch against Rust signing-policy");

    /* Delimiter-injection collision resistance: ("ab", "c") vs ("a", "bc") */
    CHECK(encode_withdrawal_intent(&col_a, "ab", "c", "SYN", 100, "dest", 1),
          "Failed to encode collision probe A");
    CHECK(encode_withdrawal_intent(&col_b, "a", "bc", "SYN", 100, "dest", 1),
          "Failed to encode collision probe B");
    CHECK(col_a.len == col_b.len, "Collision probes should share total byte length");
    CHECK(memcmp(col_a.data, col_b.data, col_a.len) != 0,
          "Length-prefixed encodings of (ab, c) and (a, bc) must differ");

    uint8_t digest_a[32];
    uint8_t digest_b[32];
    CHECK(sha256_digest(col_a.data, col_a.len, digest_a), "SHA-256(col_a) failed");
    CHECK(sha256_digest(col_b.data, col_b.len, digest_b), "SHA-256(col_b) failed");
    CHECK(memcmp(digest_a, digest_b, 32) != 0,
          "SHA-256 digests of (ab, c) and (a, bc) must differ");

    printf("[PASS] Test 3 (GCEX-03 / H-009): Canonical WithdrawalIntent digest=%s\n",
           actual_hex);
    ok = true;

cleanup:
    buf_free(&col_b);
    buf_free(&col_a);
    buf_free(&buf);
    return ok;
}

/*
 * Test 4 (GCEX-08): Key material zeroization via OPENSSL_cleanse.
 */
static bool test_key_zeroization(void) {
    uint8_t synthetic_key[32];
    for (size_t i = 0; i < sizeof(synthetic_key); ++i) {
        synthetic_key[i] = (uint8_t)(0xa5u ^ (uint8_t)i);
    }

    bool any_nonzero_before = false;
    for (size_t i = 0; i < sizeof(synthetic_key); ++i) {
        if (synthetic_key[i] != 0x00u) {
            any_nonzero_before = true;
            break;
        }
    }
    CHECK_RET(any_nonzero_before, "Synthetic key buffer must be non-zero before cleanse");

    OPENSSL_cleanse(synthetic_key, sizeof(synthetic_key));

    volatile const uint8_t *vptr = synthetic_key;
    for (size_t i = 0; i < sizeof(synthetic_key); ++i) {
        CHECK_RET(vptr[i] == 0x00u, "Key byte was not zeroized by OPENSSL_cleanse");
    }

    printf("[PASS] Test 4 (GCEX-08): 32-byte synthetic key zeroized with OPENSSL_cleanse\n");
    return true;
}

int main(void) {
    if (!test_ed25519_differential()) {
        return EXIT_FAILURE;
    }
    if (!test_secp256k1_high_s_differential()) {
        return EXIT_FAILURE;
    }
    if (!test_canonical_withdrawal_intent_digest()) {
        return EXIT_FAILURE;
    }
    if (!test_key_zeroization()) {
        return EXIT_FAILURE;
    }
    printf("All 4 OpenSSL 3 differential tests passed.\n");
    return EXIT_SUCCESS;
}
