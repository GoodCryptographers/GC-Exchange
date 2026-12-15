#include "order_book.hpp"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using gcex::AccountBalances;
using gcex::Fill;
using gcex::MatchResult;
using gcex::MatchingEngine;
using gcex::MatchingError;
using gcex::Order;
using gcex::OrderBook;
using gcex::Result;
using gcex::SelfTradePolicy;
using gcex::Side;

#define CHECK(cond)                                                                \
    do {                                                                           \
        if (!(cond)) {                                                             \
            std::ostringstream oss;                                                \
            oss << __FILE__ << ":" << __LINE__ << ": assertion failed: " << #cond; \
            throw std::runtime_error(oss.str());                                   \
        }                                                                          \
    } while (false)

#define CHECK_EQ_I128(actual, expected)                                             \
    do {                                                                            \
        const __int128 act_val = (actual);                                          \
        const __int128 exp_val = (expected);                                        \
        if (act_val != exp_val) {                                                   \
            std::ostringstream oss;                                                 \
            oss << __FILE__ << ":" << __LINE__ << ": expected "                     \
                << gcex::to_string_i128(exp_val) << ", got "                        \
                << gcex::to_string_i128(act_val);                                   \
            throw std::runtime_error(oss.str());                                    \
        }                                                                           \
    } while (false)

Order make_order(
    const std::string& id,
    const std::string& account,
    Side side,
    int64_t price_ticks,
    int64_t qty_atomic,
    uint64_t seq) {
    return Order{id, account, side, price_ticks, qty_atomic, seq};
}

bool verify_match_price_time_priority(
    const OrderBook& book_before,
    const Order& incoming,
    const MatchResult& actual) {
    OrderBook sim = book_before;
    Result<MatchResult> exp_res = sim.submit_order(incoming, 0, SelfTradePolicy::CancelResting);
    if (!exp_res.ok) {
        return false;
    }
    const MatchResult& expected = *exp_res.value;
    if (expected.fills.size() != actual.fills.size() ||
        expected.cancelled_resting != actual.cancelled_resting ||
        expected.resting_order != actual.resting_order) {
        return false;
    }
    for (std::size_t i = 0; i < expected.fills.size(); ++i) {
        const Fill& e = expected.fills[i];
        const Fill& a = actual.fills[i];
        if (e.maker_order_id != a.maker_order_id ||
            e.taker_order_id != a.taker_order_id ||
            e.maker_account != a.maker_account ||
            e.taker_account != a.taker_account ||
            e.price_ticks != a.price_ticks ||
            e.qty_atomic != a.qty_atomic ||
            e.quote_atomic != a.quote_atomic ||
            a.maker_account == a.taker_account) {
            return false;
        }
    }
    return true;
}

__int128 compute_dust_leaked_atomic(
    const AccountBalances& balances,
    const std::vector<std::pair<Fill, Side>>& executed_fills) {
    __int128 fill_residual = 0;
    __int128 expected_fees = 0;

    for (const auto& entry : executed_fills) {
        const Fill& f = entry.first;
        const Side taker_side = entry.second;
        expected_fees += f.taker_fee_atomic;

        const __int128 maker_base_delta = (taker_side == Side::Bid) ? -f.qty_atomic : f.qty_atomic;
        const __int128 taker_base_delta = -maker_base_delta;
        const __int128 base_sum = maker_base_delta + taker_base_delta;

        const __int128 buyer_quote_delta = (taker_side == Side::Bid)
            ? -(f.quote_atomic + f.taker_fee_atomic)
            : -f.quote_atomic;
        const __int128 seller_quote_delta = (taker_side == Side::Bid)
            ? f.quote_atomic
            : (f.quote_atomic - f.taker_fee_atomic);
        const __int128 fee_delta = f.taker_fee_atomic;
        const __int128 quote_sum = buyer_quote_delta + seller_quote_delta + fee_delta;

        fill_residual += (base_sum < 0 ? -base_sum : base_sum);
        fill_residual += (quote_sum < 0 ? -quote_sum : quote_sum);
    }

    const __int128 base_sum = balances.total_base_sum();
    const __int128 quote_sum = balances.total_quote_sum();
    const __int128 fee_diff = balances.fee_balance() - expected_fees;

    return fill_residual +
           (base_sum < 0 ? -base_sum : base_sum) +
           (quote_sum < 0 ? -quote_sum : quote_sum) +
           (fee_diff < 0 ? -fee_diff : fee_diff);
}

void test_price_time_fifo_priority() {
    OrderBook book;
    CHECK(book.submit_order(make_order("a1", "m1", Side::Ask, 100, 10, 1), 0).ok);
    CHECK(book.submit_order(make_order("a2", "m2", Side::Ask, 100, 10, 2), 0).ok);
    CHECK(book.submit_order(make_order("a3", "m3", Side::Ask, 99, 5, 3), 0).ok);

    // Bid at 101 for 20 must fill a3 (price 99) -> a1 (price 100, seq 1) -> 5 of a2 (price 100, seq 2).
    auto res = book.submit_order(make_order("b1", "taker", Side::Bid, 101, 20, 4), 10);
    CHECK(res.ok);
    CHECK(res.value->fills.size() == 3);

    CHECK(res.value->fills[0].maker_order_id == "a3");
    CHECK(res.value->fills[0].price_ticks == 99);
    CHECK(res.value->fills[0].qty_atomic == 5);

    CHECK(res.value->fills[1].maker_order_id == "a1");
    CHECK(res.value->fills[1].price_ticks == 100);
    CHECK(res.value->fills[1].qty_atomic == 10);

    CHECK(res.value->fills[2].maker_order_id == "a2");
    CHECK(res.value->fills[2].price_ticks == 100);
    CHECK(res.value->fills[2].qty_atomic == 5);
    CHECK(!res.value->resting_order.has_value());

    auto best_ask = book.best_ask();
    CHECK(best_ask.has_value());
    CHECK(best_ask->order_id == "a2");
    CHECK(best_ask->qty_atomic == 5);

    // Verify bid side prioritizes highest price first, then lowest seq.
    OrderBook bid_book;
    CHECK(bid_book.submit_order(make_order("b_low", "u1", Side::Bid, 95, 5, 1), 0).ok);
    CHECK(bid_book.submit_order(make_order("b_hi_late", "u2", Side::Bid, 105, 5, 10), 0).ok);
    CHECK(bid_book.submit_order(make_order("b_hi_early", "u3", Side::Bid, 105, 5, 5), 0).ok);

    auto best_bid = bid_book.best_bid();
    CHECK(best_bid.has_value());
    CHECK(best_bid->order_id == "b_hi_early");
}

void test_partial_fills_and_resting_remainder() {
    OrderBook book;
    CHECK(book.submit_order(make_order("b1", "alice", Side::Bid, 500, 12, 1), 0).ok);
    CHECK(book.submit_order(make_order("b2", "bob", Side::Bid, 500, 10, 2), 0).ok);

    auto r1 = book.submit_order(make_order("s1", "carol", Side::Ask, 500, 7, 3), 0);
    CHECK(r1.ok);
    CHECK(r1.value->fills.size() == 1);
    CHECK(r1.value->fills[0].maker_order_id == "b1");
    CHECK(r1.value->fills[0].qty_atomic == 7);
    CHECK(book.best_bid()->order_id == "b1");
    CHECK(book.best_bid()->qty_atomic == 5);

    auto r2 = book.submit_order(make_order("s2", "dave", Side::Ask, 490, 8, 4), 0);
    CHECK(r2.ok);
    CHECK(r2.value->fills.size() == 2);
    CHECK(r2.value->fills[0].maker_order_id == "b1");
    CHECK(r2.value->fills[0].qty_atomic == 5);
    CHECK(r2.value->fills[0].price_ticks == 500);
    CHECK(r2.value->fills[1].maker_order_id == "b2");
    CHECK(r2.value->fills[1].qty_atomic == 3);
    CHECK(book.best_bid()->order_id == "b2");
    CHECK(book.best_bid()->qty_atomic == 7);

    auto r3 = book.submit_order(make_order("s3", "dave", Side::Ask, 500, 15, 5), 0);
    CHECK(r3.ok);
    CHECK(r3.value->fills.size() == 1);
    CHECK(r3.value->fills[0].qty_atomic == 7);
    CHECK(r3.value->resting_order.has_value());
    CHECK(r3.value->resting_order->qty_atomic == 8);
    CHECK(!book.best_bid().has_value());
    CHECK(book.best_ask()->order_id == "s3");
    CHECK(book.best_ask()->qty_atomic == 8);
}

void test_cancel_and_empty_level_pruning() {
    OrderBook book;
    CHECK(book.submit_order(make_order("b1", "alice", Side::Bid, 100, 10, 1), 0).ok);
    CHECK(book.submit_order(make_order("a1", "bob", Side::Ask, 110, 10, 2), 0).ok);

    auto cancelled = book.cancel_order("b1");
    CHECK(cancelled.ok);
    CHECK(cancelled.value->order_id == "b1");
    CHECK(book.bids().empty());
    CHECK(!book.best_bid().has_value());
    CHECK(book.order_count() == 1);

    auto missing1 = book.cancel_order("b1");
    CHECK(!missing1.ok);
    CHECK(missing1.error == MatchingError::OrderNotFound);

    auto missing2 = book.cancel_order("missing");
    CHECK(!missing2.ok);
    CHECK(missing2.error == MatchingError::OrderNotFound);

    auto cancelled_ask = book.cancel_order("a1");
    CHECK(cancelled_ask.ok);
    CHECK(book.asks().empty());
    CHECK(book.order_count() == 0);
}

void test_self_trade_prevention() {
    OrderBook book;
    CHECK(book.submit_order(make_order("a1", "alice", Side::Ask, 100, 5, 1), 0).ok);
    CHECK(book.submit_order(make_order("a2", "bob", Side::Ask, 100, 6, 2), 0).ok);

    // RejectTaker leaves book intact.
    auto rej = book.submit_order(
        make_order("b_rej", "alice", Side::Bid, 100, 8, 3),
        0,
        SelfTradePolicy::RejectTaker);
    CHECK(!rej.ok);
    CHECK(rej.error == MatchingError::SelfTradePrevented);
    CHECK(book.order_count() == 2);
    CHECK(book.best_ask()->order_id == "a1");

    // CancelResting cancels alice's resting ask and fills against bob's ask.
    auto res = book.submit_order(
        make_order("b1", "alice", Side::Bid, 100, 8, 4),
        0,
        SelfTradePolicy::CancelResting);
    CHECK(res.ok);
    CHECK(res.value->cancelled_resting.size() == 1);
    CHECK(res.value->cancelled_resting[0].order_id == "a1");
    CHECK(res.value->fills.size() == 1);
    CHECK(res.value->fills[0].maker_order_id == "a2");
    CHECK(res.value->fills[0].maker_account == "bob");
    CHECK(res.value->fills[0].qty_atomic == 6);
    CHECK(res.value->resting_order.has_value());
    CHECK(res.value->resting_order->qty_atomic == 2);
    CHECK(book.best_bid()->order_id == "b1");
    CHECK(!book.best_ask().has_value());
}

void test_overflow_protection_near_int64_max() {
    const int64_t max64 = std::numeric_limits<int64_t>::max();

    OrderBook book;
    CHECK(book.submit_order(make_order("o1", "a", Side::Bid, 0, 10, 1), 0).error ==
          MatchingError::NonPositivePrice);
    CHECK(book.submit_order(make_order("o2", "a", Side::Bid, -5, 10, 2), 0).error ==
          MatchingError::NonPositivePrice);
    CHECK(book.submit_order(make_order("o3", "a", Side::Bid, 10, 0, 3), 0).error ==
          MatchingError::NonPositiveQuantity);
    CHECK(book.submit_order(make_order("o4", "a", Side::Bid, 10, -1, 4), 0).error ==
          MatchingError::NonPositiveQuantity);
    CHECK(book.submit_order(make_order("o5", "a", Side::Bid, 10, 10, 5), -1).error ==
          MatchingError::Overflow);
    CHECK(book.submit_order(make_order("o6", "a", Side::Bid, 10, 10, 6), 10001).error ==
          MatchingError::Overflow);

    // Near INT64_MAX: price * qty fits in __int128 (~2^126), so fee_bps=0 succeeds without 64-bit overflow!
    OrderBook huge_book;
    auto huge_ask = huge_book.submit_order(make_order("a_huge", "maker", Side::Ask, max64, max64, 1), 0);
    CHECK(huge_ask.ok);
    auto huge_bid = huge_book.submit_order(make_order("b_huge", "taker", Side::Bid, max64, max64, 2), 0);
    CHECK(huge_bid.ok);
    CHECK(huge_bid.value->fills.size() == 1);
    const __int128 expected_notional = static_cast<__int128>(max64) * static_cast<__int128>(max64);
    CHECK_EQ_I128(huge_bid.value->fills[0].quote_atomic, expected_notional);
    CHECK_EQ_I128(huge_bid.value->fills[0].taker_fee_atomic, 0);

    // Near INT64_MAX with non-zero fee_bps (15 bps): quote_atomic * 15 overflows __int128 -> atomically rejected.
    OrderBook fee_overflow_book;
    CHECK(fee_overflow_book.submit_order(
        make_order("a_ovf", "maker", Side::Ask, max64, max64, 1), 15).ok);
    auto ovf_res = fee_overflow_book.submit_order(
        make_order("b_ovf", "taker", Side::Bid, max64, max64, 2), 15);
    CHECK(!ovf_res.ok);
    CHECK(ovf_res.error == MatchingError::Overflow);
    // Book must remain untouched after overflow rejection.
    CHECK(fee_overflow_book.order_count() == 1);
    CHECK(fee_overflow_book.best_ask()->order_id == "a_ovf");
    CHECK(fee_overflow_book.best_ask()->qty_atomic == max64);

    // Insufficient balance must reject atomically across both book and balances.
    auto eng_res = MatchingEngine::create(25);
    CHECK(eng_res.ok);
    MatchingEngine engine = std::move(*eng_res.value);
    CHECK(engine.register_trader("alice").ok);
    CHECK(engine.register_trader("bob").ok);
    CHECK(engine.deposit_base("alice", 10).ok);
    CHECK(engine.deposit_quote("bob", 500).ok);  // Too small for 100 * 10 + fee.

    CHECK(engine.submit_order(make_order("a1", "alice", Side::Ask, 100, 10, 1)).ok);
    auto ins_res = engine.submit_order(make_order("b1", "bob", Side::Bid, 100, 10, 2));
    CHECK(!ins_res.ok);
    CHECK(ins_res.error == MatchingError::InsufficientBalance);
    CHECK(engine.book().order_count() == 1);
    CHECK_EQ_I128(*engine.balances().base_balance("alice").value, 10);
    CHECK_EQ_I128(*engine.balances().base_balance("bob").value, 0);
    CHECK_EQ_I128(*engine.balances().quote_balance("bob").value, 500);
    CHECK_EQ_I128(*engine.balances().quote_balance("alice").value, 0);
    CHECK(engine.balances().verify_conservation());
}

void test_cross_language_reference_vectors() {
    // Vector 1: Cross-language reference vector matching Rust matching-engine formula:
    // fee_bps = 15, Maker Ask price=50000, qty=10, Taker Bid price=50000, qty=4
    // -> quote=200000, fee=(200000 * 15) / 10000 = 300, buyer quote delta -200300,
    // seller quote delta +200000, fee delta +300, dust 0.
    {
        auto eng_res = MatchingEngine::create(15);
        CHECK(eng_res.ok);
        MatchingEngine engine = std::move(*eng_res.value);
        CHECK(engine.register_trader("seller").ok);
        CHECK(engine.register_trader("buyer").ok);

        const __int128 init_seller_base = 100;
        const __int128 init_buyer_quote = 1000000;
        CHECK(engine.deposit_base("seller", init_seller_base).ok);
        CHECK(engine.deposit_quote("buyer", init_buyer_quote).ok);

        CHECK(engine.submit_order(make_order("ask-1", "seller", Side::Ask, 50000, 10, 1)).ok);
        auto res = engine.submit_order(make_order("bid-1", "buyer", Side::Bid, 50000, 4, 2));
        CHECK(res.ok);
        CHECK(res.value->fills.size() == 1);
        CHECK(!res.value->resting_order.has_value());

        const Fill& fill = res.value->fills[0];
        CHECK(fill.price_ticks == 50000);
        CHECK(fill.qty_atomic == 4);
        CHECK_EQ_I128(fill.quote_atomic, 200000);
        CHECK_EQ_I128(fill.taker_fee_atomic, 300);

        const __int128 buyer_quote_delta =
            *engine.balances().quote_balance("buyer").value - init_buyer_quote;
        const __int128 seller_quote_delta =
            *engine.balances().quote_balance("seller").value;
        const __int128 fee_delta = engine.balances().fee_balance();
        const __int128 dust = buyer_quote_delta + seller_quote_delta + fee_delta;

        CHECK_EQ_I128(buyer_quote_delta, -200300);
        CHECK_EQ_I128(seller_quote_delta, 200000);
        CHECK_EQ_I128(fee_delta, 300);
        CHECK_EQ_I128(dust, 0);

        const __int128 seller_base_delta =
            *engine.balances().base_balance("seller").value - init_seller_base;
        const __int128 buyer_base_delta = *engine.balances().base_balance("buyer").value;
        CHECK_EQ_I128(seller_base_delta, -4);
        CHECK_EQ_I128(buyer_base_delta, 4);
        CHECK_EQ_I128(seller_base_delta + buyer_base_delta, 0);

        CHECK(engine.book().best_ask().has_value());
        CHECK(engine.book().best_ask()->qty_atomic == 6);
        CHECK(engine.balances().verify_conservation());
    }

    // Vector 2: Rust exact_fee_rounding_and_atomic_settlement_zero_dust (fee_bps = 33).
    {
        auto eng_res = MatchingEngine::create(33);
        CHECK(eng_res.ok);
        MatchingEngine engine = std::move(*eng_res.value);
        CHECK(engine.register_trader("alice").ok);
        CHECK(engine.register_trader("bob").ok);
        CHECK(engine.deposit_base("alice", 100).ok);
        CHECK(engine.deposit_quote("alice", 10000).ok);
        CHECK(engine.deposit_base("bob", 100).ok);
        CHECK(engine.deposit_quote("bob", 10000).ok);

        // Case 1: Taker Bid. quote = 101 * 3 = 303, fee = (303 * 33) / 10000 = 0.
        CHECK(engine.submit_order(make_order("a1", "alice", Side::Ask, 101, 3, 1)).ok);
        auto r1 = engine.submit_order(make_order("b1", "bob", Side::Bid, 101, 3, 2));
        CHECK(r1.ok);
        CHECK_EQ_I128(r1.value->fills[0].quote_atomic, 303);
        CHECK_EQ_I128(r1.value->fills[0].taker_fee_atomic, 0);
        CHECK_EQ_I128(engine.balances().fee_balance(), 0);
        CHECK_EQ_I128(*engine.balances().quote_balance("alice").value, 10303);
        CHECK_EQ_I128(*engine.balances().quote_balance("bob").value, 9697);

        // Case 2: Taker Ask. quote = 250 * 5 = 1250, fee = (1250 * 33) / 10000 = 4.
        CHECK(engine.submit_order(make_order("b2", "bob", Side::Bid, 250, 5, 3)).ok);
        auto r2 = engine.submit_order(make_order("a2", "alice", Side::Ask, 250, 5, 4));
        CHECK(r2.ok);
        CHECK_EQ_I128(r2.value->fills[0].quote_atomic, 1250);
        CHECK_EQ_I128(r2.value->fills[0].taker_fee_atomic, 4);
        CHECK_EQ_I128(*engine.balances().quote_balance("bob").value, 9697 - 1250);
        CHECK_EQ_I128(*engine.balances().quote_balance("alice").value, 10303 + 1246);
        CHECK_EQ_I128(engine.balances().fee_balance(), 4);
        CHECK_EQ_I128(*engine.balances().base_balance("alice").value, 92);
        CHECK_EQ_I128(*engine.balances().base_balance("bob").value, 108);
        CHECK(engine.balances().verify_conservation());
    }
}

void test_200_order_deterministic_seeded_simulation() {
    const uint64_t seed = 20261214ULL;
    std::mt19937_64 rng(seed);

    auto eng_res = MatchingEngine::create(25);
    CHECK(eng_res.ok);
    MatchingEngine engine = std::move(*eng_res.value);

    const std::vector<std::string> traders = {"trader_0", "trader_1", "trader_2", "trader_3"};
    for (const auto& t : traders) {
        CHECK(engine.register_trader(t).ok);
        CHECK(engine.deposit_base(t, 10000000).ok);
        CHECK(engine.deposit_quote(t, 100000000000LL).ok);
    }

    std::vector<std::string> active_order_ids;
    std::vector<std::pair<Fill, Side>> executed_fills;
    uint64_t seq = 1;
    std::size_t orders_processed = 0;

    // Warm-up orders guaranteeing crossing fills, partial fills, and STP collisions.
    const std::vector<Order> warmup = {
        make_order("ord-w1", traders[0], Side::Ask, 1000, 30, seq++),
        make_order("ord-w2", traders[1], Side::Ask, 1000, 40, seq++),
        make_order("ord-w3", traders[0], Side::Bid, 1000, 15, seq++),
    };

    for (const auto& ord : warmup) {
        const OrderBook before = engine.book();
        auto res = engine.submit_order(ord);
        CHECK(res.ok);
        ++orders_processed;
        CHECK(verify_match_price_time_priority(before, ord, *res.value));

        for (const auto& c : res.value->cancelled_resting) {
            active_order_ids.erase(
                std::remove(active_order_ids.begin(), active_order_ids.end(), c.order_id),
                active_order_ids.end());
        }
        if (res.value->resting_order.has_value()) {
            active_order_ids.push_back(res.value->resting_order->order_id);
        }
        for (const auto& f : res.value->fills) {
            if (!engine.book().get_order(f.maker_order_id).has_value()) {
                active_order_ids.erase(
                    std::remove(active_order_ids.begin(), active_order_ids.end(), f.maker_order_id),
                    active_order_ids.end());
            }
            executed_fills.emplace_back(f, ord.side);
        }
    }

    std::uniform_int_distribution<std::size_t> trader_dist(0, traders.size() - 1);
    std::uniform_int_distribution<int> side_dist(0, 1);
    std::uniform_int_distribution<int64_t> price_dist(995, 1005);
    std::uniform_int_distribution<int64_t> qty_dist(1, 60);
    std::uniform_int_distribution<int> cancel_coin(0, 4);

    // 200 deterministic seeded order placements (plus periodic cancels of resting orders).
    for (int step = 0; step < 200; ++step) {
        if (!active_order_ids.empty() && cancel_coin(rng) == 0) {
            std::uniform_int_distribution<std::size_t> pick_dist(0, active_order_ids.size() - 1);
            const std::size_t pick = pick_dist(rng);
            const std::string cancel_id = active_order_ids[pick];
            active_order_ids[pick] = active_order_ids.back();
            active_order_ids.pop_back();
            CHECK(engine.cancel_order(cancel_id).ok);
        }

        const std::string& trader = traders[trader_dist(rng)];
        const Side side = (side_dist(rng) == 0) ? Side::Bid : Side::Ask;
        const int64_t price_ticks = price_dist(rng);
        const int64_t qty_atomic = qty_dist(rng);
        const uint64_t current_seq = seq++;

        const Order ord = make_order(
            "ord-sim-" + std::to_string(step) + "-" + std::to_string(current_seq),
            trader,
            side,
            price_ticks,
            qty_atomic,
            current_seq);

        const OrderBook before = engine.book();
        auto res = engine.submit_order(ord);
        CHECK(res.ok);
        ++orders_processed;
        CHECK(verify_match_price_time_priority(before, ord, *res.value));

        for (const auto& c : res.value->cancelled_resting) {
            active_order_ids.erase(
                std::remove(active_order_ids.begin(), active_order_ids.end(), c.order_id),
                active_order_ids.end());
        }
        if (res.value->resting_order.has_value()) {
            active_order_ids.push_back(res.value->resting_order->order_id);
        }
        for (const auto& f : res.value->fills) {
            if (!engine.book().get_order(f.maker_order_id).has_value()) {
                active_order_ids.erase(
                    std::remove(active_order_ids.begin(), active_order_ids.end(), f.maker_order_id),
                    active_order_ids.end());
            }
            executed_fills.emplace_back(f, side);
        }

        CHECK(engine.balances().all_trader_balances_non_negative());
        CHECK(engine.balances().verify_conservation());
        CHECK_EQ_I128(compute_dust_leaked_atomic(engine.balances(), executed_fills), 0);
    }

    CHECK(orders_processed == 203);
    CHECK(!executed_fills.empty());
    CHECK(engine.balances().fee_balance() > 0);
    CHECK(engine.balances().verify_conservation());
    CHECK_EQ_I128(compute_dust_leaked_atomic(engine.balances(), executed_fills), 0);
}

}  // namespace

int main() {
    struct TestCase {
        const char* name;
        void (*fn)();
    };

    const TestCase tests[] = {
        {"price_time_fifo_priority", test_price_time_fifo_priority},
        {"partial_fills_and_resting_remainder", test_partial_fills_and_resting_remainder},
        {"cancel_and_empty_level_pruning", test_cancel_and_empty_level_pruning},
        {"self_trade_prevention", test_self_trade_prevention},
        {"overflow_protection_near_int64_max", test_overflow_protection_near_int64_max},
        {"cross_language_reference_vectors", test_cross_language_reference_vectors},
        {"200_order_deterministic_seeded_simulation", test_200_order_deterministic_seeded_simulation},
    };

    int failed = 0;
    for (const auto& tc : tests) {
        try {
            tc.fn();
            std::cout << "[PASS] " << tc.name << "\n";
        } catch (const std::exception& ex) {
            ++failed;
            std::cerr << "[FAIL] " << tc.name << ": " << ex.what() << "\n";
        }
    }

    if (failed != 0) {
        std::cerr << failed << " test(s) failed\n";
        return 1;
    }
    std::cout << "All " << (sizeof(tests) / sizeof(tests[0])) << " tests passed\n";
    return 0;
}
