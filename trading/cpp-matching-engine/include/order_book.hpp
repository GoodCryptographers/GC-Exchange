#ifndef GCEX_ORDER_BOOK_HPP
#define GCEX_ORDER_BOOK_HPP

#include <cstddef>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace gcex {

inline constexpr int64_t kBpsDenominator = 10000;

constexpr __int128 i128_max() {
    return static_cast<__int128>((static_cast<unsigned __int128>(1) << 127) - 1);
}

constexpr __int128 i128_min() {
    return -i128_max() - 1;
}

inline bool checked_add_i128(__int128 a, __int128 b, __int128& out) {
    if (b > 0 && a > i128_max() - b) {
        return false;
    }
    if (b < 0 && a < i128_min() - b) {
        return false;
    }
    out = a + b;
    return true;
}

inline bool checked_sub_i128(__int128 a, __int128 b, __int128& out) {
    if (b < 0 && a > i128_max() + b) {
        return false;
    }
    if (b > 0 && a < i128_min() + b) {
        return false;
    }
    out = a - b;
    return true;
}

inline bool checked_mul_i128(__int128 a, __int128 b, __int128& out) {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if ((a == -1 && b == i128_min()) || (b == -1 && a == i128_min())) {
        return false;
    }
    if (a > 0) {
        if (b > 0) {
            if (a > i128_max() / b) {
                return false;
            }
        } else {
            if (b < i128_min() / a) {
                return false;
            }
        }
    } else {
        if (b > 0) {
            if (a < i128_min() / b) {
                return false;
            }
        } else {
            if (a < i128_max() / b) {
                return false;
            }
        }
    }
    out = a * b;
    return true;
}

std::string to_string_i128(__int128 value);

enum class Side {
    Bid,
    Ask,
};

enum class SelfTradePolicy {
    CancelResting,
    RejectTaker,
};

enum class MatchingError {
    NonPositivePrice,
    NonPositiveQuantity,
    Overflow,
    SelfTradePrevented,
    OrderNotFound,
    AccountNotFound,
    DuplicateAccount,
    InsufficientBalance,
    DustLeakage,
};

const char* to_string(MatchingError err);

template <typename T>
struct Result {
    bool ok = false;
    MatchingError error = MatchingError::Overflow;
    std::optional<T> value;

    static Result<T> success(T val) {
        Result<T> r;
        r.ok = true;
        r.value = std::move(val);
        return r;
    }

    static Result<T> failure(MatchingError err) {
        Result<T> r;
        r.ok = false;
        r.error = err;
        return r;
    }
};

template <>
struct Result<void> {
    bool ok = false;
    MatchingError error = MatchingError::Overflow;

    static Result<void> success() {
        Result<void> r;
        r.ok = true;
        return r;
    }

    static Result<void> failure(MatchingError err) {
        Result<void> r;
        r.ok = false;
        r.error = err;
        return r;
    }
};

struct Order {
    std::string order_id;
    std::string account_id;
    Side side;
    int64_t price_ticks;
    int64_t qty_atomic;
    uint64_t seq;
};

inline bool operator==(const Order& lhs, const Order& rhs) {
    return lhs.order_id == rhs.order_id &&
           lhs.account_id == rhs.account_id &&
           lhs.side == rhs.side &&
           lhs.price_ticks == rhs.price_ticks &&
           lhs.qty_atomic == rhs.qty_atomic &&
           lhs.seq == rhs.seq;
}

inline bool operator!=(const Order& lhs, const Order& rhs) {
    return !(lhs == rhs);
}

struct Fill {
    std::string maker_order_id;
    std::string taker_order_id;
    std::string maker_account;
    std::string taker_account;
    int64_t price_ticks;
    int64_t qty_atomic;
    __int128 quote_atomic;
    __int128 taker_fee_atomic;
};

struct MatchResult {
    std::vector<Fill> fills;
    std::vector<Order> cancelled_resting;
    std::optional<Order> resting_order;
};

Result<__int128> compute_taker_fee_atomic(__int128 quote_atomic, int64_t fee_bps);

class OrderBook {
public:
    OrderBook() = default;

    const std::map<int64_t, std::deque<Order>>& bids() const { return bids_; }
    const std::map<int64_t, std::deque<Order>>& asks() const { return asks_; }

    std::optional<Order> best_bid() const;
    std::optional<Order> best_ask() const;
    std::size_t order_count() const;
    std::optional<Order> get_order(const std::string& order_id) const;

    Result<MatchResult> submit_order(
        const Order& order,
        int64_t fee_bps,
        SelfTradePolicy stp = SelfTradePolicy::CancelResting);

    Result<Order> cancel_order(const std::string& order_id);

private:
    Result<MatchResult> apply_order(
        const Order& order,
        int64_t fee_bps,
        SelfTradePolicy stp);

    void insert_resting(const Order& order);
    static std::optional<Order> remove_from_side(
        std::map<int64_t, std::deque<Order>>& side_map,
        const std::string& order_id);

    std::map<int64_t, std::deque<Order>> bids_;
    std::map<int64_t, std::deque<Order>> asks_;
};

class AccountBalances {
public:
    AccountBalances() = default;

    Result<void> register_trader(const std::string& account_id);
    bool has_trader(const std::string& account_id) const;

    Result<void> deposit_base(const std::string& account_id, __int128 amount_atomic);
    Result<void> deposit_quote(const std::string& account_id, __int128 amount_atomic);

    Result<void> apply_fills(const std::vector<Fill>& fills, Side taker_side);

    Result<__int128> base_balance(const std::string& account_id) const;
    Result<__int128> quote_balance(const std::string& account_id) const;

    __int128 omnibus_base_balance() const { return omnibus_base_; }
    __int128 omnibus_quote_balance() const { return omnibus_quote_; }
    __int128 fee_balance() const { return fee_quote_; }

    __int128 total_base_sum() const;
    __int128 total_quote_sum() const;
    bool all_trader_balances_non_negative() const;
    bool verify_conservation() const;

private:
    struct TraderAccount {
        __int128 base = 0;
        __int128 quote = 0;
    };

    std::map<std::string, TraderAccount> traders_;
    __int128 omnibus_base_ = 0;
    __int128 omnibus_quote_ = 0;
    __int128 fee_quote_ = 0;
};

class MatchingEngine {
public:
    explicit MatchingEngine(int64_t fee_bps = 0);

    static Result<MatchingEngine> create(int64_t fee_bps);

    Result<void> register_trader(const std::string& account_id);
    Result<void> deposit_base(const std::string& account_id, __int128 amount_atomic);
    Result<void> deposit_quote(const std::string& account_id, __int128 amount_atomic);

    Result<MatchResult> submit_order(
        const Order& order,
        SelfTradePolicy stp = SelfTradePolicy::CancelResting);

    Result<Order> cancel_order(const std::string& order_id);

    const OrderBook& book() const { return book_; }
    const AccountBalances& balances() const { return balances_; }
    int64_t fee_bps() const { return fee_bps_; }

private:
    OrderBook book_;
    AccountBalances balances_;
    int64_t fee_bps_ = 0;
};

}  // namespace gcex

#endif  // GCEX_ORDER_BOOK_HPP
