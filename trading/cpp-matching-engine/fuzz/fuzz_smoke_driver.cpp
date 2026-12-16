#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

namespace {

uint64_t xorshift64(uint64_t& state) {
    uint64_t x = state;
    x ^= x << 13U;
    x ^= x >> 7U;
    x ^= x << 17U;
    state = x;
    return x;
}

bool run_case(const uint8_t* data, size_t size) {
    return LLVMFuzzerTestOneInput(data, size) == 0;
}

}  // namespace

int main() {
    constexpr size_t kMaxLen = 256U;
    constexpr size_t kNumPseudoRandomCases = 256U;

    std::array<uint8_t, kMaxLen> zeros{};
    std::array<uint8_t, kMaxLen> ones{};
    ones.fill(0xFFU);

    if (!run_case(nullptr, 0U)) {
        return 1;
    }

    const std::array<size_t, 8> edge_lengths = {0U, 1U, 2U, 22U, 64U, 128U, 255U, 256U};
    for (size_t len : edge_lengths) {
        if (!run_case(zeros.data(), len) || !run_case(ones.data(), len)) {
            return 1;
        }
    }

    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    std::array<uint8_t, kMaxLen> buf{};
    for (size_t i = 0; i < kNumPseudoRandomCases; ++i) {
        const size_t len = (i * kMaxLen) / (kNumPseudoRandomCases - 1U);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<uint8_t>(xorshift64(rng) & 0xFFU);
        }
        if (!run_case(buf.data(), len)) {
            return 1;
        }
    }

    std::printf("cpp-matching-engine fuzz smoke: 256 prng + edge cases passed\n");
    return 0;
}
