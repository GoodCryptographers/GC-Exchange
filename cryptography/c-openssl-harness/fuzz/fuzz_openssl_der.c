#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t *data;
    size_t len;
    size_t cap;
} FuzzByteBuf;

static void fuzz_buf_free(FuzzByteBuf *buf) {
    if (buf != NULL && buf->data != NULL) {
        OPENSSL_cleanse(buf->data, buf->cap);
        free(buf->data);
        buf->data = NULL;
        buf->len = 0;
        buf->cap = 0;
    }
}

static bool fuzz_buf_reserve(FuzzByteBuf *buf, size_t extra) {
    if (extra > SIZE_MAX - buf->len) {
        return false;
    }
    size_t needed = buf->len + extra;
    if (needed <= buf->cap) {
        return true;
    }
    size_t new_cap = (buf->cap == 0) ? 128u : buf->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2u) {
            return false;
        }
        new_cap *= 2u;
    }
    uint8_t *new_data = realloc(buf->data, new_cap);
    if (new_data == NULL) {
        return false;
    }
    buf->data = new_data;
    buf->cap = new_cap;
    return true;
}

static bool fuzz_buf_append_bytes(FuzzByteBuf *buf, const void *src, size_t len) {
    if (!fuzz_buf_reserve(buf, len)) {
        return false;
    }
    if (len > 0 && src != NULL) {
        memcpy(buf->data + buf->len, src, len);
        buf->len += len;
    }
    return true;
}

static bool fuzz_buf_append_u32_be(FuzzByteBuf *buf, uint32_t v) {
    uint8_t be[4] = {
        (uint8_t)((v >> 24) & 0xffu),
        (uint8_t)((v >> 16) & 0xffu),
        (uint8_t)((v >> 8) & 0xffu),
        (uint8_t)(v & 0xffu),
    };
    return fuzz_buf_append_bytes(buf, be, sizeof(be));
}

static bool fuzz_buf_append_len_prefixed(FuzzByteBuf *buf,
                                         const uint8_t *field,
                                         size_t len) {
    if (len > UINT32_MAX) {
        return false;
    }
    return fuzz_buf_append_u32_be(buf, (uint32_t)len) &&
           fuzz_buf_append_bytes(buf, field, len);
}

static bool encode_intent_frame(FuzzByteBuf *out,
                                const uint8_t *intent_id,
                                size_t intent_id_len,
                                const uint8_t *account_id,
                                size_t account_id_len,
                                const uint8_t *asset,
                                size_t asset_len,
                                const uint8_t amount_be[16],
                                const uint8_t *destination,
                                size_t destination_len,
                                const uint8_t nonce_be[8]) {
    static const char kDomain[] = "GCEX-V1-WITHDRAWAL-INTENT";
    const size_t domain_len = sizeof(kDomain) - 1u;

    out->len = 0;
    return fuzz_buf_append_bytes(out, kDomain, domain_len) &&
           fuzz_buf_append_len_prefixed(out, intent_id, intent_id_len) &&
           fuzz_buf_append_len_prefixed(out, account_id, account_id_len) &&
           fuzz_buf_append_len_prefixed(out, asset, asset_len) &&
           fuzz_buf_append_bytes(out, amount_be, 16u) &&
           fuzz_buf_append_len_prefixed(out, destination, destination_len) &&
           fuzz_buf_append_bytes(out, nonce_be, 8u);
}

/*
 * Fuzz target A: d2i_ECDSA_SIG DER decoding + strict canonical DER + BIP-62
 * low-S (s <= order / 2) verification on NID_secp256k1.
 */
static void fuzz_secp256k1_der_bip62(const uint8_t *data, size_t size) {
    if (size > (size_t)LONG_MAX) {
        return;
    }

    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BN_CTX *bn_ctx = BN_CTX_new();
    BIGNUM *order = BN_new();
    BIGNUM *half_order = BN_new();
    BIGNUM *twin_s = NULL;
    ECDSA_SIG *sig = NULL;
    unsigned char *reencoded = NULL;

    if (group == NULL || bn_ctx == NULL || order == NULL || half_order == NULL) {
        goto cleanup;
    }
    if (EC_GROUP_get_order(group, order, bn_ctx) != 1) {
        goto cleanup;
    }
    if (BN_rshift1(half_order, order) != 1) {
        goto cleanup;
    }

    const unsigned char *p = data;
    sig = d2i_ECDSA_SIG(NULL, &p, (long)size);
    if (sig == NULL) {
        goto cleanup;
    }

    bool no_trailing = ((size_t)(p - data) == size);
    int re_len = i2d_ECDSA_SIG(sig, &reencoded);
    bool canonical_der = (no_trailing && re_len > 0 && (size_t)re_len == size &&
                          memcmp(reencoded, data, size) == 0);

    const BIGNUM *r = NULL;
    const BIGNUM *s = NULL;
    ECDSA_SIG_get0(sig, &r, &s);
    if (r == NULL || s == NULL) {
        goto cleanup;
    }

    bool r_in_range = (!BN_is_zero(r) && !BN_is_negative(r) && BN_cmp(r, order) < 0);
    bool s_in_range = (!BN_is_zero(s) && !BN_is_negative(s) && BN_cmp(s, order) < 0);
    bool s_is_low = (s_in_range && BN_cmp(s, half_order) <= 0);

    if (canonical_der && r_in_range && s_in_range) {
        twin_s = BN_new();
        if (twin_s == NULL || BN_mod_sub(twin_s, order, s, order, bn_ctx) != 1) {
            goto cleanup;
        }
        bool twin_is_low = (!BN_is_zero(twin_s) && BN_cmp(twin_s, half_order) <= 0);
        /* secp256k1 order is odd: for 0 < s < order, exactly one of {s, order - s} <= order / 2. */
        if (s_is_low == twin_is_low) {
            __builtin_trap();
        }
    }

cleanup:
    OPENSSL_free(reencoded);
    BN_free(twin_s);
    ECDSA_SIG_free(sig);
    BN_free(half_order);
    BN_free(order);
    BN_CTX_free(bn_ctx);
    EC_GROUP_free(group);
    ERR_clear_error();
}

/*
 * Fuzz target B: GCEX-V1-WITHDRAWAL-INTENT canonical length-prefixed framing
 * and SHA-256 hashing over split fuzzer inputs via EVP_Digest.
 */
static void fuzz_withdrawal_intent_framing(const uint8_t *data, size_t size) {
    static const char kDomain[] = "GCEX-V1-WITHDRAWAL-INTENT";
    const size_t domain_len = sizeof(kDomain) - 1u;

    uint8_t amount_be[16];
    uint8_t nonce_be[8];
    memset(amount_be, 0, sizeof(amount_be));
    memset(nonce_be, 0, sizeof(nonce_be));

    size_t amount_copy = (size < sizeof(amount_be)) ? size : sizeof(amount_be);
    if (amount_copy > 0) {
        memcpy(amount_be, data, amount_copy);
    }

    const uint8_t *rem = data + amount_copy;
    size_t rem_len = size - amount_copy;
    size_t nonce_copy = (rem_len < sizeof(nonce_be)) ? rem_len : sizeof(nonce_be);
    if (nonce_copy > 0) {
        memcpy(nonce_be, rem, nonce_copy);
    }

    const uint8_t *fields = rem + nonce_copy;
    size_t fields_len = rem_len - nonce_copy;

    /* Split remaining fuzzer bytes across the 4 variable-length fields. */
    size_t l0 = 0;
    size_t l1 = 0;
    size_t l2 = 0;
    size_t l3 = 0;
    if (fields_len > 0) {
        l0 = (size_t)data[0] % (fields_len + 1u);
        size_t left1 = fields_len - l0;
        l1 = (size > 1 && left1 > 0) ? ((size_t)data[1] % (left1 + 1u)) : 0u;
        size_t left2 = left1 - l1;
        l2 = (size > 2 && left2 > 0) ? ((size_t)data[2] % (left2 + 1u)) : 0u;
        l3 = left2 - l2;
    }

    const uint8_t *f0 = fields;
    const uint8_t *f1 = fields + l0;
    const uint8_t *f2 = fields + l0 + l1;
    const uint8_t *f3 = fields + l0 + l1 + l2;

    FuzzByteBuf frame_a = {0};
    FuzzByteBuf frame_b = {0};

    if (!encode_intent_frame(&frame_a, f0, l0, f1, l1, f2, l2, amount_be, f3, l3, nonce_be)) {
        goto cleanup;
    }

    size_t expected_len = domain_len + 4u + l0 + 4u + l1 + 4u + l2 + 16u + 4u + l3 + 8u;
    if (frame_a.len != expected_len || memcmp(frame_a.data, kDomain, domain_len) != 0) {
        __builtin_trap();
    }

    uint8_t digest_a[EVP_MAX_MD_SIZE];
    unsigned int digest_a_len = 0;
    if (EVP_Digest(frame_a.data, frame_a.len, digest_a, &digest_a_len, EVP_sha256(), NULL) != 1 ||
        digest_a_len != 32u) {
        goto cleanup;
    }

    /* Boundary-shift probe: moving 1 byte from f0 into f1 must yield distinct framing. */
    if (l0 > 0) {
        const uint8_t *f0_shifted = f0;
        size_t l0_shifted = l0 - 1u;
        const uint8_t *f1_shifted = f0 + l0_shifted;
        size_t l1_shifted = l1 + 1u;

        if (!encode_intent_frame(&frame_b,
                                 f0_shifted,
                                 l0_shifted,
                                 f1_shifted,
                                 l1_shifted,
                                 f2,
                                 l2,
                                 amount_be,
                                 f3,
                                 l3,
                                 nonce_be)) {
            goto cleanup;
        }
        if (frame_a.len != frame_b.len ||
            memcmp(frame_a.data, frame_b.data, frame_a.len) == 0) {
            __builtin_trap();
        }

        uint8_t digest_b[EVP_MAX_MD_SIZE];
        unsigned int digest_b_len = 0;
        if (EVP_Digest(frame_b.data, frame_b.len, digest_b, &digest_b_len, EVP_sha256(), NULL) != 1 ||
            digest_b_len != 32u) {
            goto cleanup;
        }
    }

cleanup:
    fuzz_buf_free(&frame_b);
    fuzz_buf_free(&frame_a);
    ERR_clear_error();
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == NULL || size == 0) {
        return 0;
    }

    fuzz_secp256k1_der_bip62(data, size);
    fuzz_withdrawal_intent_framing(data, size);
    return 0;
}
