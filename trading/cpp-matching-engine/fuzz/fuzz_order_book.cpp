#include "order_book.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace {

uint16_t read_u16_le(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

int64_t read_i64_le(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (8 * i);
    }
    int64_t out = 0;
    std::memcpy(&out, &v, sizeof(out));
    return out;
}

int64_t decode_edge_or_value(uint8_t selector, int64_t raw_val) {
    switch (selector % 16U) {
        case 0:
            return 0;
        case 1:
            return -1;
        case 2:
            return 1;
        case 3:
            return std::numeric_limits<int64_t>::max();
        case 4:
            return std::numeric_limits<int64_t>::min();
        case 5:
            return std::numeric_limits<int64_t>::max() / 2;
        case 6:
            return (raw_val == std::numeric_limits<int64_t>::min())
                       ? 1
                       : (raw_val < 0 ? -raw_val : raw_val);
        default: {
            uint64_t mag = static_cast<uint64_t>(raw_val);
            return static_cast<int64_t>((mag % 10000ULL) + 1ULL);
        }
    }
}

void assert_engine_invariants(
    const gcex::MatchingEngine& engine,
    __int128 expected_fees_atomic) {
    const gcex::AccountBalances& bal = engine.balances();
    if (!bal.all_trader_balances_non_negative()) {
        __builtin_trap();
    }
    if (bal.total_base_sum() != 0 || bal.total_quote_sum() != 0) {
        __builtin_trap();
    }
    if (!bal.verify_conservation()) {
        __builtin_trap();
    }
    if (bal.fee_balance() != expected_fees_atomic) {
        __builtin_trap();
    }

    const auto best_bid = engine.book().best_bid();
    const auto best_ask = engine.book().best_ask();
    if (best_bid.has_value() && best_ask.has_value()) {
        if (best_bid->price_ticks >= best_ask->price_ticks) {
            __builtin_trap();
        }
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (data == nullptr || size < 2U) {
        return 0;
    }

    const uint16_t raw_fee = read_u16_le(data);
    // Exercise out-of-range fee rejection when raw_fee > kBpsDenominator, then initialize cleanly.
    if (raw_fee > static_cast<uint16_t>(gcex::kBpsDenominator)) {
        auto invalid = gcex::MatchingEngine::create(static_cast<int64_t>(raw_fee));
        if (invalid.ok) {
            __builtin_trap();
        }
    }
    const int64_t fee_bps = static_cast<int64_t>(raw_fee % (gcex::kBpsDenominator + 1));

    auto engine_res = gcex::MatchingEngine::create(fee_bps);
    if (!engine_res.ok || !engine_res.value.has_value()) {
        __builtin_trap();
    }
    gcex::MatchingEngine engine = std::move(*engine_res.value);

    const std::vector<std::string> traders = {"trader_0", "trader_1", "trader_2", "trader_3"};
    for (const auto& t : traders) {
        if (!engine.register_trader(t).ok) {
            __builtin_trap();
        }
        if (!engine.deposit_base(t, static_cast<__int128>(1000000000LL)).ok) {
            __builtin_trap();
        }
        if (!engine.deposit_quote(t, static_cast<__int128>(1000000000000000LL)).ok) {
            __builtin_trap();
        }
    }

    __int128 expected_fees_atomic = 0;
    assert_engine_invariants(engine, expected_fees_atomic);

    constexpr size_t kChunkSize = 20;
    size_t offset = 2;
    uint64_t seq = 1;
    std::vector<std::string> active_order_ids;

    while (offset + kChunkSize <= size) {
        const uint8_t* chunk = data + offset;
        offset += kChunkSize;

        const uint8_t opcode = chunk[0] % 6U;
        const std::string& trader = traders[chunk[1] % traders.size()];
        const gcex::SelfTradePolicy stp = (chunk[2] & 0x80U) != 0U
                                              ? gcex::SelfTradePolicy::RejectTaker
                                              : gcex::SelfTradePolicy::CancelResting;
        const int64_t raw_price = read_i64_le(chunk + 4);
        const int64_t raw_qty = read_i64_le(chunk + 12);

        if (opcode <= 3U) {
            const gcex::Side side = (opcode % 2U == 0U) ? gcex::Side::Bid : gcex::Side::Ask;
            const int64_t price_ticks = decode_edge_or_value(chunk[2], raw_price);
            const int64_t qty_atomic = decode_edge_or_value(chunk[3], raw_qty);

            gcex::Order order;
            order.order_id = "fz-" + std::to_string(seq);
            order.account_id = trader;
            order.side = side;
            order.price_ticks = price_ticks;
            order.qty_atomic = qty_atomic;
            order.seq = seq++;

            auto res = engine.submit_order(order, stp);
            if (res.ok && res.value.has_value()) {
                for (const auto& fill : res.value->fills) {
                    if (fill.qty_atomic <= 0 || fill.price_ticks <= 0 || fill.quote_atomic <= 0) {
                        __builtin_trap();
                    }
                    __int128 expected_quote = 0;
                    if (!gcex::checked_mul_i128(
                            static_cast<__int128>(fill.price_ticks),
                            static_cast<__int128>(fill.qty_atomic),
                            expected_quote) ||
                        expected_quote != fill.quote_atomic) {
                        __builtin_trap();
                    }
                    auto fee_res = gcex::compute_taker_fee_atomic(fill.quote_atomic, fee_bps);
                    if (!fee_res.ok || !fee_res.value.has_value() ||
                        *fee_res.value != fill.taker_fee_atomic) {
                        __builtin_trap();
                    }
                    if (!gcex::checked_add_i128(
                            expected_fees_atomic,
                            fill.taker_fee_atomic,
                            expected_fees_atomic)) {
                        __builtin_trap();
                    }
                }
                for (const auto& cancelled : res.value->cancelled_resting) {
                    for (size_t i = 0; i < active_order_ids.size();) {
                        if (active_order_ids[i] == cancelled.order_id) {
                            active_order_ids[i] = active_order_ids.back();
                            active_order_ids.pop_back();
                        } else {
                            ++i;
                        }
                    }
                }
                if (res.value->resting_order.has_value()) {
                    active_order_ids.push_back(order.order_id);
                }
            }
        } else if (opcode == 4U) {
            if (!active_order_ids.empty() && (chunk[2] % 4U != 0U)) {
                const size_t idx = static_cast<size_t>(chunk[3]) % active_order_ids.size();
                const std::string target = active_order_ids[idx];
                active_order_ids[idx] = active_order_ids.back();
                active_order_ids.pop_back();
                (void)engine.cancel_order(target);
            } else {
                (void)engine.cancel_order("nonexistent-fuzz-order");
            }
        } else {
            const __int128 dep = static_cast<__int128>(decode_edge_or_value(chunk[2], raw_qty));
            if ((chunk[3] & 1U) == 0U) {
                (void)engine.deposit_base(trader, dep);
            } else {
                (void)engine.deposit_quote(trader, dep);
            }
        }

        assert_engine_invariants(engine, expected_fees_atomic);
    }

    return 0;
}
