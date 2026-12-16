#include "order_book.hpp"

#include <cctype>
#include <fstream>
#include <iostream>
#include <limits>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

const char* error_tag(gcex::MatchingError err) {
    switch (err) {
        case gcex::MatchingError::NonPositivePrice:
            return "INVALID_PRICE";
        case gcex::MatchingError::NonPositiveQuantity:
            return "INVALID_QTY";
        case gcex::MatchingError::Overflow:
            return "OVERFLOW";
        case gcex::MatchingError::SelfTradePrevented:
            return "SELF_TRADE";
        case gcex::MatchingError::OrderNotFound:
            return "ORDER_NOT_FOUND";
        case gcex::MatchingError::AccountNotFound:
            return "ACCOUNT_NOT_FOUND";
        case gcex::MatchingError::DuplicateAccount:
            return "DUPLICATE_ACCOUNT";
        case gcex::MatchingError::InsufficientBalance:
            return "INSUFFICIENT_BALANCE";
        case gcex::MatchingError::DustLeakage:
            return "DUST_LEAKAGE";
    }
    return "UNKNOWN";
}

bool parse_i128(const std::string& s, __int128& out) {
    if (s.empty()) {
        return false;
    }
    std::size_t idx = 0;
    bool negative = false;
    if (s[0] == '-') {
        negative = true;
        idx = 1;
    } else if (s[0] == '+') {
        idx = 1;
    }
    if (idx >= s.size()) {
        return false;
    }

    __int128 acc = 0;
    for (; idx < s.size(); ++idx) {
        unsigned char ch = static_cast<unsigned char>(s[idx]);
        if (!std::isdigit(ch)) {
            return false;
        }
        __int128 digit = static_cast<__int128>(ch - '0');
        if (!gcex::checked_mul_i128(acc, 10, acc)) {
            return false;
        }
        if (negative) {
            if (!gcex::checked_sub_i128(acc, digit, acc)) {
                return false;
            }
        } else {
            if (!gcex::checked_add_i128(acc, digit, acc)) {
                return false;
            }
        }
    }
    out = acc;
    return true;
}

bool parse_i64(const std::string& s, int64_t& out) {
    __int128 v = 0;
    if (!parse_i128(s, v)) {
        return false;
    }
    if (v < static_cast<__int128>(std::numeric_limits<int64_t>::min()) ||
        v > static_cast<__int128>(std::numeric_limits<int64_t>::max())) {
        return false;
    }
    out = static_cast<int64_t>(v);
    return true;
}

bool parse_u64(const std::string& s, uint64_t& out) {
    if (s.empty() || s[0] == '-') {
        return false;
    }
    __int128 v = 0;
    if (!parse_i128(s, v)) {
        return false;
    }
    if (v < 0 || v > static_cast<__int128>(std::numeric_limits<uint64_t>::max())) {
        return false;
    }
    out = static_cast<uint64_t>(v);
    return true;
}

__int128 abs_i128(__int128 v) {
    if (v == gcex::i128_min()) {
        return gcex::i128_max();
    }
    unsigned __int128 uv = static_cast<unsigned __int128>(v);
    return (v < 0)
        ? static_cast<__int128>(static_cast<unsigned __int128>(0) - uv)
        : v;
}

std::string trim(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::vector<std::string> split_ws(const std::string& s) {
    std::vector<std::string> tokens;
    std::istringstream iss(s);
    std::string tok;
    while (iss >> tok) {
        tokens.push_back(std::move(tok));
    }
    return tokens;
}

__int128 compute_dust_leaked(
    const gcex::AccountBalances& balances,
    const std::vector<std::pair<gcex::Fill, gcex::Side>>& executed_fills) {
    __int128 fill_residual = 0;
    __int128 expected_fees = 0;

    for (const auto& entry : executed_fills) {
        const gcex::Fill& fill = entry.first;
        const gcex::Side taker_side = entry.second;
        expected_fees += fill.taker_fee_atomic;

        const __int128 qty = static_cast<__int128>(fill.qty_atomic);
        const __int128 quote = fill.quote_atomic;
        const __int128 fee = fill.taker_fee_atomic;

        __int128 maker_base_delta = (taker_side == gcex::Side::Bid) ? -qty : qty;
        __int128 taker_base_delta = (taker_side == gcex::Side::Bid) ? qty : -qty;
        __int128 buyer_quote_delta = (taker_side == gcex::Side::Bid) ? -(quote + fee) : -quote;
        __int128 seller_quote_delta = (taker_side == gcex::Side::Bid) ? quote : (quote - fee);

        __int128 b_sum = maker_base_delta + taker_base_delta;
        __int128 q_sum = buyer_quote_delta + seller_quote_delta + fee;
        fill_residual += abs_i128(b_sum) + abs_i128(q_sum);
    }

    __int128 base_sum = balances.total_base_sum();
    __int128 quote_sum = balances.total_quote_sum();
    __int128 fee_delta = abs_i128(balances.fee_balance() - expected_fees);

    return fill_residual + abs_i128(base_sum) + abs_i128(quote_sum) + fee_delta;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: cpp_diff_runner <corpus_path>\n";
        return 2;
    }

    const std::string corpus_path = argv[1];
    std::ifstream infile(corpus_path);
    if (!infile.is_open()) {
        std::cerr << "diff_runner error: failed to open corpus '" << corpus_path << "'\n";
        return 1;
    }

    std::optional<gcex::MatchingEngine> engine;
    std::set<std::string> accounts;
    std::vector<std::pair<gcex::Fill, gcex::Side>> executed_fills;

    std::string raw_line;
    std::size_t line_num = 0;
    while (std::getline(infile, raw_line)) {
        ++line_num;
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#') {
            continue;
        }
        std::vector<std::string> tokens = split_ws(line);
        const std::string& cmd = tokens[0];

        if (cmd == "FEE_BPS" && tokens.size() == 2) {
            if (engine.has_value()) {
                std::cerr << "line " << line_num << ": duplicate FEE_BPS command\n";
                return 1;
            }
            int64_t fee_bps = 0;
            if (!parse_i64(tokens[1], fee_bps)) {
                std::cerr << "line " << line_num << ": invalid FEE_BPS '" << tokens[1] << "'\n";
                return 1;
            }
            auto created = gcex::MatchingEngine::create(fee_bps);
            if (!created.ok) {
                std::cerr << "line " << line_num << ": FEE_BPS failed: "
                          << gcex::to_string(created.error) << "\n";
                return 1;
            }
            engine = std::move(*created.value);
        } else if (cmd == "REGISTER" && tokens.size() == 2) {
            if (!engine.has_value()) {
                std::cerr << "line " << line_num << ": FEE_BPS must precede REGISTER\n";
                return 1;
            }
            auto res = engine->register_trader(tokens[1]);
            if (!res.ok) {
                std::cerr << "line " << line_num << ": REGISTER failed: "
                          << gcex::to_string(res.error) << "\n";
                return 1;
            }
            accounts.insert(tokens[1]);
        } else if (cmd == "DEPOSIT_BASE" && tokens.size() == 3) {
            if (!engine.has_value()) {
                std::cerr << "line " << line_num << ": FEE_BPS must precede DEPOSIT_BASE\n";
                return 1;
            }
            __int128 amt = 0;
            if (!parse_i128(tokens[2], amt)) {
                std::cerr << "line " << line_num << ": invalid amount '" << tokens[2] << "'\n";
                return 1;
            }
            auto res = engine->deposit_base(tokens[1], amt);
            if (!res.ok) {
                std::cerr << "line " << line_num << ": DEPOSIT_BASE failed: "
                          << gcex::to_string(res.error) << "\n";
                return 1;
            }
        } else if (cmd == "DEPOSIT_QUOTE" && tokens.size() == 3) {
            if (!engine.has_value()) {
                std::cerr << "line " << line_num << ": FEE_BPS must precede DEPOSIT_QUOTE\n";
                return 1;
            }
            __int128 amt = 0;
            if (!parse_i128(tokens[2], amt)) {
                std::cerr << "line " << line_num << ": invalid amount '" << tokens[2] << "'\n";
                return 1;
            }
            auto res = engine->deposit_quote(tokens[1], amt);
            if (!res.ok) {
                std::cerr << "line " << line_num << ": DEPOSIT_QUOTE failed: "
                          << gcex::to_string(res.error) << "\n";
                return 1;
            }
        } else if (cmd == "ORDER" && tokens.size() == 7) {
            if (!engine.has_value()) {
                std::cerr << "line " << line_num << ": FEE_BPS must precede ORDER\n";
                return 1;
            }
            gcex::Side side = gcex::Side::Bid;
            if (tokens[3] == "BID") {
                side = gcex::Side::Bid;
            } else if (tokens[3] == "ASK") {
                side = gcex::Side::Ask;
            } else {
                std::cerr << "line " << line_num << ": invalid side '" << tokens[3] << "'\n";
                return 1;
            }
            int64_t price_ticks = 0;
            int64_t qty_atomic = 0;
            uint64_t seq = 0;
            if (!parse_i64(tokens[4], price_ticks) ||
                !parse_i64(tokens[5], qty_atomic) ||
                !parse_u64(tokens[6], seq)) {
                std::cerr << "line " << line_num << ": invalid ORDER numeric fields\n";
                return 1;
            }

            gcex::Order order{
                tokens[1],
                tokens[2],
                side,
                price_ticks,
                qty_atomic,
                seq,
            };

            auto res = engine->submit_order(order);
            if (res.ok) {
                const gcex::MatchResult& mr = *res.value;
                std::string resting_str = mr.resting_order.has_value()
                    ? std::to_string(mr.resting_order->qty_atomic)
                    : "NONE";
                std::cout << "ORDER " << tokens[1]
                          << " OK fills=" << mr.fills.size()
                          << " cancelled=" << mr.cancelled_resting.size()
                          << " resting=" << resting_str << "\n";
                for (const gcex::Fill& fill : mr.fills) {
                    std::cout << "FILL maker=" << fill.maker_order_id
                              << " taker=" << fill.taker_order_id
                              << " maker_acct=" << fill.maker_account
                              << " taker_acct=" << fill.taker_account
                              << " price=" << fill.price_ticks
                              << " qty=" << fill.qty_atomic
                              << " quote=" << gcex::to_string_i128(fill.quote_atomic)
                              << " fee=" << gcex::to_string_i128(fill.taker_fee_atomic)
                              << "\n";
                    executed_fills.emplace_back(fill, side);
                }
                for (const gcex::Order& cancelled : mr.cancelled_resting) {
                    std::cout << "STP_CANCEL " << cancelled.order_id << "\n";
                }
            } else {
                std::cout << "ORDER " << tokens[1] << " ERR " << error_tag(res.error) << "\n";
            }
        } else if (cmd == "CANCEL" && tokens.size() == 2) {
            if (!engine.has_value()) {
                std::cerr << "line " << line_num << ": FEE_BPS must precede CANCEL\n";
                return 1;
            }
            auto res = engine->cancel_order(tokens[1]);
            if (res.ok) {
                std::cout << "CANCEL " << tokens[1] << " OK qty=" << res.value->qty_atomic << "\n";
            } else {
                std::cout << "CANCEL " << tokens[1] << " ERR " << error_tag(res.error) << "\n";
            }
        } else {
            std::cerr << "line " << line_num << ": unrecognized command '" << line << "'\n";
            return 1;
        }
    }

    if (!engine.has_value()) {
        std::cerr << "diff_runner error: corpus did not contain FEE_BPS\n";
        return 1;
    }

    for (const std::string& acct : accounts) {
        auto b_res = engine->balances().base_balance(acct);
        auto q_res = engine->balances().quote_balance(acct);
        if (!b_res.ok || !q_res.ok) {
            std::cerr << "failed to read balances for '" << acct << "'\n";
            return 1;
        }
        std::cout << "BAL " << acct
                  << " base=" << gcex::to_string_i128(*b_res.value)
                  << " quote=" << gcex::to_string_i128(*q_res.value) << "\n";
    }

    __int128 fee_bal = engine->balances().fee_balance();
    __int128 dust = compute_dust_leaked(engine->balances(), executed_fills);
    bool conservation_ok = (dust == 0) && engine->balances().verify_conservation();

    std::cout << "FEE_BAL " << gcex::to_string_i128(fee_bal) << "\n";
    std::cout << "DUST " << gcex::to_string_i128(dust) << "\n";
    std::cout << "CONSERVATION " << (conservation_ok ? "OK" : "FAIL") << "\n";

    return 0;
}
