#include "order_book.hpp"

#include <algorithm>
#include <utility>

namespace gcex {

std::string to_string_i128(__int128 value) {
    if (value == 0) {
        return "0";
    }
    bool negative = value < 0;
    unsigned __int128 mag = negative
        ? static_cast<unsigned __int128>(-(value + 1)) + 1ULL
        : static_cast<unsigned __int128>(value);

    std::string digits;
    while (mag > 0) {
        digits.push_back(static_cast<char>('0' + (mag % 10)));
        mag /= 10;
    }
    if (negative) {
        digits.push_back('-');
    }
    std::reverse(digits.begin(), digits.end());
    return digits;
}

const char* to_string(MatchingError err) {
    switch (err) {
        case MatchingError::NonPositivePrice:
            return "NonPositivePrice";
        case MatchingError::NonPositiveQuantity:
            return "NonPositiveQuantity";
        case MatchingError::Overflow:
            return "Overflow";
        case MatchingError::SelfTradePrevented:
            return "SelfTradePrevented";
        case MatchingError::OrderNotFound:
            return "OrderNotFound";
        case MatchingError::AccountNotFound:
            return "AccountNotFound";
        case MatchingError::DuplicateAccount:
            return "DuplicateAccount";
        case MatchingError::InsufficientBalance:
            return "InsufficientBalance";
        case MatchingError::DustLeakage:
            return "DustLeakage";
    }
    return "Unknown";
}

Result<__int128> compute_taker_fee_atomic(__int128 quote_atomic, int64_t fee_bps) {
    if (fee_bps < 0 || fee_bps > kBpsDenominator || quote_atomic < 0) {
        return Result<__int128>::failure(MatchingError::Overflow);
    }
    __int128 product = 0;
    if (!checked_mul_i128(quote_atomic, static_cast<__int128>(fee_bps), product)) {
        return Result<__int128>::failure(MatchingError::Overflow);
    }
    return Result<__int128>::success(product / static_cast<__int128>(kBpsDenominator));
}

std::optional<Order> OrderBook::best_bid() const {
    if (bids_.empty()) {
        return std::nullopt;
    }
    const auto& queue = bids_.rbegin()->second;
    if (queue.empty()) {
        return std::nullopt;
    }
    return queue.front();
}

std::optional<Order> OrderBook::best_ask() const {
    if (asks_.empty()) {
        return std::nullopt;
    }
    const auto& queue = asks_.begin()->second;
    if (queue.empty()) {
        return std::nullopt;
    }
    return queue.front();
}

std::size_t OrderBook::order_count() const {
    std::size_t total = 0;
    for (const auto& kv : bids_) {
        total += kv.second.size();
    }
    for (const auto& kv : asks_) {
        total += kv.second.size();
    }
    return total;
}

std::optional<Order> OrderBook::get_order(const std::string& order_id) const {
    for (const auto& kv : bids_) {
        for (const auto& o : kv.second) {
            if (o.order_id == order_id) {
                return o;
            }
        }
    }
    for (const auto& kv : asks_) {
        for (const auto& o : kv.second) {
            if (o.order_id == order_id) {
                return o;
            }
        }
    }
    return std::nullopt;
}

Result<MatchResult> OrderBook::submit_order(
    const Order& order,
    int64_t fee_bps,
    SelfTradePolicy stp) {
    if (order.price_ticks <= 0) {
        return Result<MatchResult>::failure(MatchingError::NonPositivePrice);
    }
    if (order.qty_atomic <= 0) {
        return Result<MatchResult>::failure(MatchingError::NonPositiveQuantity);
    }
    if (fee_bps < 0 || fee_bps > kBpsDenominator) {
        return Result<MatchResult>::failure(MatchingError::Overflow);
    }

    __int128 notional = 0;
    if (!checked_mul_i128(
            static_cast<__int128>(order.price_ticks),
            static_cast<__int128>(order.qty_atomic),
            notional)) {
        return Result<MatchResult>::failure(MatchingError::Overflow);
    }

    // Stage on a copy so any error (RejectTaker or mid-match Overflow) leaves *this unmodified.
    OrderBook staged = *this;
    Result<MatchResult> result = staged.apply_order(order, fee_bps, stp);
    if (!result.ok) {
        return result;
    }
    *this = std::move(staged);
    return result;
}

Result<MatchResult> OrderBook::apply_order(
    const Order& order,
    int64_t fee_bps,
    SelfTradePolicy stp) {
    int64_t remaining_qty = order.qty_atomic;
    MatchResult result;

    while (remaining_qty > 0) {
        std::optional<int64_t> opp_price;
        if (order.side == Side::Bid) {
            if (!asks_.empty()) {
                opp_price = asks_.begin()->first;
            }
        } else {
            if (!bids_.empty()) {
                opp_price = bids_.rbegin()->first;
            }
        }
        if (!opp_price.has_value()) {
            break;
        }

        const bool crosses = (order.side == Side::Bid)
            ? (*opp_price <= order.price_ticks)
            : (*opp_price >= order.price_ticks);
        if (!crosses) {
            break;
        }

        auto& opp_book = (order.side == Side::Bid) ? asks_ : bids_;
        auto level_it = opp_book.find(*opp_price);
        if (level_it == opp_book.end() || level_it->second.empty()) {
            break;
        }
        auto& queue = level_it->second;

        if (queue.front().account_id == order.account_id) {
            if (stp == SelfTradePolicy::CancelResting) {
                result.cancelled_resting.push_back(queue.front());
                queue.pop_front();
                if (queue.empty()) {
                    opp_book.erase(level_it);
                }
                continue;
            }
            return Result<MatchResult>::failure(MatchingError::SelfTradePrevented);
        }

        Order& maker = queue.front();
        const int64_t fill_qty = std::min(remaining_qty, maker.qty_atomic);

        __int128 quote_atomic = 0;
        if (!checked_mul_i128(
                static_cast<__int128>(maker.price_ticks),
                static_cast<__int128>(fill_qty),
                quote_atomic)) {
            return Result<MatchResult>::failure(MatchingError::Overflow);
        }

        Result<__int128> fee_res = compute_taker_fee_atomic(quote_atomic, fee_bps);
        if (!fee_res.ok) {
            return Result<MatchResult>::failure(fee_res.error);
        }
        const __int128 taker_fee_atomic = *fee_res.value;

        __int128 settlement_check = 0;
        if (order.side == Side::Bid) {
            if (!checked_add_i128(quote_atomic, taker_fee_atomic, settlement_check)) {
                return Result<MatchResult>::failure(MatchingError::Overflow);
            }
        } else {
            if (!checked_sub_i128(quote_atomic, taker_fee_atomic, settlement_check)) {
                return Result<MatchResult>::failure(MatchingError::Overflow);
            }
        }

        Fill fill;
        fill.maker_order_id = maker.order_id;
        fill.taker_order_id = order.order_id;
        fill.maker_account = maker.account_id;
        fill.taker_account = order.account_id;
        fill.price_ticks = maker.price_ticks;
        fill.qty_atomic = fill_qty;
        fill.quote_atomic = quote_atomic;
        fill.taker_fee_atomic = taker_fee_atomic;
        result.fills.push_back(std::move(fill));

        remaining_qty -= fill_qty;
        maker.qty_atomic -= fill_qty;

        if (maker.qty_atomic == 0) {
            queue.pop_front();
            if (queue.empty()) {
                opp_book.erase(level_it);
            }
        }
    }

    if (remaining_qty > 0) {
        Order rest = order;
        rest.qty_atomic = remaining_qty;
        insert_resting(rest);
        result.resting_order = std::move(rest);
    }

    return Result<MatchResult>::success(std::move(result));
}

void OrderBook::insert_resting(const Order& order) {
    auto& side_map = (order.side == Side::Bid) ? bids_ : asks_;
    auto& queue = side_map[order.price_ticks];
    if (queue.empty() || queue.back().seq <= order.seq) {
        queue.push_back(order);
        return;
    }
    auto pos = std::upper_bound(
        queue.begin(),
        queue.end(),
        order.seq,
        [](uint64_t seq, const Order& existing) { return seq < existing.seq; });
    queue.insert(pos, order);
}

Result<Order> OrderBook::cancel_order(const std::string& order_id) {
    if (auto removed = remove_from_side(bids_, order_id)) {
        return Result<Order>::success(std::move(*removed));
    }
    if (auto removed = remove_from_side(asks_, order_id)) {
        return Result<Order>::success(std::move(*removed));
    }
    return Result<Order>::failure(MatchingError::OrderNotFound);
}

std::optional<Order> OrderBook::remove_from_side(
    std::map<int64_t, std::deque<Order>>& side_map,
    const std::string& order_id) {
    for (auto map_it = side_map.begin(); map_it != side_map.end(); ++map_it) {
        auto& queue = map_it->second;
        for (auto q_it = queue.begin(); q_it != queue.end(); ++q_it) {
            if (q_it->order_id == order_id) {
                Order removed = std::move(*q_it);
                queue.erase(q_it);
                if (queue.empty()) {
                    side_map.erase(map_it);
                }
                return removed;
            }
        }
    }
    return std::nullopt;
}

Result<void> AccountBalances::register_trader(const std::string& account_id) {
    if (account_id.empty()) {
        return Result<void>::failure(MatchingError::AccountNotFound);
    }
    if (traders_.find(account_id) != traders_.end()) {
        return Result<void>::failure(MatchingError::DuplicateAccount);
    }
    traders_.emplace(account_id, TraderAccount{});
    return Result<void>::success();
}

bool AccountBalances::has_trader(const std::string& account_id) const {
    return traders_.find(account_id) != traders_.end();
}

Result<void> AccountBalances::deposit_base(
    const std::string& account_id,
    __int128 amount_atomic) {
    if (amount_atomic <= 0) {
        return Result<void>::failure(MatchingError::NonPositiveQuantity);
    }
    auto it = traders_.find(account_id);
    if (it == traders_.end()) {
        return Result<void>::failure(MatchingError::AccountNotFound);
    }
    __int128 next_trader_base = 0;
    __int128 next_omnibus_base = 0;
    if (!checked_add_i128(it->second.base, amount_atomic, next_trader_base) ||
        !checked_sub_i128(omnibus_base_, amount_atomic, next_omnibus_base)) {
        return Result<void>::failure(MatchingError::Overflow);
    }
    it->second.base = next_trader_base;
    omnibus_base_ = next_omnibus_base;
    return Result<void>::success();
}

Result<void> AccountBalances::deposit_quote(
    const std::string& account_id,
    __int128 amount_atomic) {
    if (amount_atomic <= 0) {
        return Result<void>::failure(MatchingError::NonPositiveQuantity);
    }
    auto it = traders_.find(account_id);
    if (it == traders_.end()) {
        return Result<void>::failure(MatchingError::AccountNotFound);
    }
    __int128 next_trader_quote = 0;
    __int128 next_omnibus_quote = 0;
    if (!checked_add_i128(it->second.quote, amount_atomic, next_trader_quote) ||
        !checked_sub_i128(omnibus_quote_, amount_atomic, next_omnibus_quote)) {
        return Result<void>::failure(MatchingError::Overflow);
    }
    it->second.quote = next_trader_quote;
    omnibus_quote_ = next_omnibus_quote;
    return Result<void>::success();
}

Result<void> AccountBalances::apply_fills(
    const std::vector<Fill>& fills,
    Side taker_side) {
    if (fills.empty()) {
        return Result<void>::success();
    }

    AccountBalances staged = *this;

    for (const Fill& fill : fills) {
        if (fill.qty_atomic <= 0 || fill.price_ticks <= 0 || fill.quote_atomic <= 0) {
            return Result<void>::failure(MatchingError::NonPositiveQuantity);
        }
        if (fill.taker_fee_atomic < 0 || fill.taker_fee_atomic > fill.quote_atomic) {
            return Result<void>::failure(MatchingError::Overflow);
        }

        auto maker_it = staged.traders_.find(fill.maker_account);
        auto taker_it = staged.traders_.find(fill.taker_account);
        if (maker_it == staged.traders_.end() || taker_it == staged.traders_.end()) {
            return Result<void>::failure(MatchingError::AccountNotFound);
        }

        const __int128 qty = static_cast<__int128>(fill.qty_atomic);
        const __int128 quote = fill.quote_atomic;
        const __int128 fee = fill.taker_fee_atomic;

        __int128 maker_base_delta = 0;
        __int128 taker_base_delta = 0;
        __int128 buyer_quote_delta = 0;
        __int128 seller_quote_delta = 0;
        __int128 fee_delta = fee;

        if (taker_side == Side::Bid) {
            // Taker buys base from maker and pays quote_atomic + taker_fee_atomic.
            maker_base_delta = -qty;
            taker_base_delta = qty;

            __int128 taker_debit = 0;
            if (!checked_add_i128(quote, fee, taker_debit)) {
                return Result<void>::failure(MatchingError::Overflow);
            }
            buyer_quote_delta = -taker_debit;
            seller_quote_delta = quote;
        } else {
            // Taker sells base to maker and receives quote_atomic - taker_fee_atomic.
            maker_base_delta = qty;
            taker_base_delta = -qty;

            __int128 taker_proceeds = 0;
            if (!checked_sub_i128(quote, fee, taker_proceeds)) {
                return Result<void>::failure(MatchingError::Overflow);
            }
            buyer_quote_delta = -quote;
            seller_quote_delta = taker_proceeds;
        }

        // Verify zero dust leakage on both legs before applying.
        __int128 base_sum = 0;
        __int128 quote_sum_partial = 0;
        __int128 quote_sum = 0;
        if (!checked_add_i128(maker_base_delta, taker_base_delta, base_sum) ||
            !checked_add_i128(buyer_quote_delta, seller_quote_delta, quote_sum_partial) ||
            !checked_add_i128(quote_sum_partial, fee_delta, quote_sum)) {
            return Result<void>::failure(MatchingError::Overflow);
        }
        if (base_sum != 0 || quote_sum != 0) {
            return Result<void>::failure(MatchingError::DustLeakage);
        }

        __int128 next_maker_base = 0;
        __int128 next_taker_base = 0;
        if (!checked_add_i128(maker_it->second.base, maker_base_delta, next_maker_base) ||
            !checked_add_i128(taker_it->second.base, taker_base_delta, next_taker_base)) {
            return Result<void>::failure(MatchingError::Overflow);
        }
        if (next_maker_base < 0 || next_taker_base < 0) {
            return Result<void>::failure(MatchingError::InsufficientBalance);
        }

        __int128 maker_quote_delta = (taker_side == Side::Bid) ? seller_quote_delta : buyer_quote_delta;
        __int128 taker_quote_delta = (taker_side == Side::Bid) ? buyer_quote_delta : seller_quote_delta;

        __int128 next_maker_quote = 0;
        __int128 next_taker_quote = 0;
        __int128 next_fee_quote = 0;
        if (!checked_add_i128(maker_it->second.quote, maker_quote_delta, next_maker_quote) ||
            !checked_add_i128(taker_it->second.quote, taker_quote_delta, next_taker_quote) ||
            !checked_add_i128(staged.fee_quote_, fee_delta, next_fee_quote)) {
            return Result<void>::failure(MatchingError::Overflow);
        }
        if (next_maker_quote < 0 || next_taker_quote < 0 || next_fee_quote < 0) {
            return Result<void>::failure(MatchingError::InsufficientBalance);
        }

        maker_it->second.base = next_maker_base;
        taker_it->second.base = next_taker_base;
        maker_it->second.quote = next_maker_quote;
        taker_it->second.quote = next_taker_quote;
        staged.fee_quote_ = next_fee_quote;
    }

    *this = std::move(staged);
    return Result<void>::success();
}

Result<__int128> AccountBalances::base_balance(const std::string& account_id) const {
    auto it = traders_.find(account_id);
    if (it == traders_.end()) {
        return Result<__int128>::failure(MatchingError::AccountNotFound);
    }
    return Result<__int128>::success(it->second.base);
}

Result<__int128> AccountBalances::quote_balance(const std::string& account_id) const {
    auto it = traders_.find(account_id);
    if (it == traders_.end()) {
        return Result<__int128>::failure(MatchingError::AccountNotFound);
    }
    return Result<__int128>::success(it->second.quote);
}

__int128 AccountBalances::total_base_sum() const {
    __int128 sum = omnibus_base_;
    for (const auto& kv : traders_) {
        sum += kv.second.base;
    }
    return sum;
}

__int128 AccountBalances::total_quote_sum() const {
    __int128 sum = omnibus_quote_ + fee_quote_;
    for (const auto& kv : traders_) {
        sum += kv.second.quote;
    }
    return sum;
}

bool AccountBalances::all_trader_balances_non_negative() const {
    if (fee_quote_ < 0) {
        return false;
    }
    for (const auto& kv : traders_) {
        if (kv.second.base < 0 || kv.second.quote < 0) {
            return false;
        }
    }
    return true;
}

bool AccountBalances::verify_conservation() const {
    return all_trader_balances_non_negative() &&
           total_base_sum() == 0 &&
           total_quote_sum() == 0;
}

MatchingEngine::MatchingEngine(int64_t fee_bps) : fee_bps_(fee_bps) {}

Result<MatchingEngine> MatchingEngine::create(int64_t fee_bps) {
    if (fee_bps < 0 || fee_bps > kBpsDenominator) {
        return Result<MatchingEngine>::failure(MatchingError::Overflow);
    }
    return Result<MatchingEngine>::success(MatchingEngine(fee_bps));
}

Result<void> MatchingEngine::register_trader(const std::string& account_id) {
    return balances_.register_trader(account_id);
}

Result<void> MatchingEngine::deposit_base(
    const std::string& account_id,
    __int128 amount_atomic) {
    return balances_.deposit_base(account_id, amount_atomic);
}

Result<void> MatchingEngine::deposit_quote(
    const std::string& account_id,
    __int128 amount_atomic) {
    return balances_.deposit_quote(account_id, amount_atomic);
}

Result<MatchResult> MatchingEngine::submit_order(
    const Order& order,
    SelfTradePolicy stp) {
    if (fee_bps_ < 0 || fee_bps_ > kBpsDenominator) {
        return Result<MatchResult>::failure(MatchingError::Overflow);
    }

    OrderBook staged_book = book_;
    Result<MatchResult> match_res = staged_book.submit_order(order, fee_bps_, stp);
    if (!match_res.ok) {
        return match_res;
    }

    if (!match_res.value->fills.empty()) {
        Result<void> settle_res = balances_.apply_fills(match_res.value->fills, order.side);
        if (!settle_res.ok) {
            return Result<MatchResult>::failure(settle_res.error);
        }
    }

    book_ = std::move(staged_book);
    return match_res;
}

Result<Order> MatchingEngine::cancel_order(const std::string& order_id) {
    return book_.cancel_order(order_id);
}

}  // namespace gcex
