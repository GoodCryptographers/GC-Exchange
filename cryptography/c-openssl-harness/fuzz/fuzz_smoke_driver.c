#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13u;
    x ^= x >> 7u;
    x ^= x << 17u;
    *state = x;
    return x;
}

static int run_case(const uint8_t *data, size_t size) {
    return LLVMFuzzerTestOneInput(data, size) == 0;
}

int main(void) {
    enum {
        kMaxLen = 256,
        kNumPseudoRandomCases = 256
    };

    uint8_t zeros[kMaxLen];
    uint8_t ones[kMaxLen];
    uint8_t buf[kMaxLen];
    memset(zeros, 0x00, sizeof(zeros));
    memset(ones, 0xFF, sizeof(ones));
    memset(buf, 0x00, sizeof(buf));

    if (!run_case(NULL, 0u)) {
        return 1;
    }

    static const size_t edge_lengths[] = {0u, 1u, 2u, 22u, 64u, 128u, 255u, 256u};
    const size_t num_edges = sizeof(edge_lengths) / sizeof(edge_lengths[0]);
    for (size_t i = 0; i < num_edges; ++i) {
        size_t len = edge_lengths[i];
        if (!run_case(zeros, len) || !run_case(ones, len)) {
            return 1;
        }
    }

    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < (size_t)kNumPseudoRandomCases; ++i) {
        size_t len = (i * (size_t)kMaxLen) / ((size_t)kNumPseudoRandomCases - 1u);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = (uint8_t)(xorshift64(&rng) & 0xFFu);
        }
        if (!run_case(buf, len)) {
            return 1;
        }
    }

    printf("c-openssl-harness fuzz smoke: 256 prng + edge cases passed\n");
    return 0;
}
