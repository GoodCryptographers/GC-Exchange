package org.goodcryptographers.gcex;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Integrated matching engine pairing an {@link OrderBook} with exact {@link BigInteger} double-entry
 * base ({@code {acct}_BASE}, {@code sys_omnibus_BASE}) and quote ({@code {acct}_QUOTE},
 * {@code sys_omnibus_QUOTE}, {@code sys_fee_QUOTE}) account balances.
 */
public final class MatchingEngine {
    public static final String BASE_ASSET = "SYN_BTC";
    public static final String QUOTE_ASSET = "SYN_USD";
    public static final String SYS_OMNIBUS_BASE_ACCOUNT = "sys_omnibus_BASE";
    public static final String SYS_OMNIBUS_QUOTE_ACCOUNT = "sys_omnibus_QUOTE";
    public static final String SYS_FEE_QUOTE_ACCOUNT = "sys_fee_QUOTE";

    private OrderBook book = new OrderBook();
    private final Map<String, BigInteger> baseAccounts = new LinkedHashMap<>();
    private final Map<String, BigInteger> quoteAccounts = new LinkedHashMap<>();
    private final long feeBps;

    public MatchingEngine(long feeBps) {
        if (feeBps < 0L || feeBps > OrderBook.BPS_DENOMINATOR) {
            throw new MatchingException(
                    MatchingException.ErrorCode.OVERFLOW,
                    "feeBps out of [0, 10000] bounds: " + feeBps);
        }
        this.feeBps = feeBps;
        this.baseAccounts.put(SYS_OMNIBUS_BASE_ACCOUNT, BigInteger.ZERO);
        this.quoteAccounts.put(SYS_OMNIBUS_QUOTE_ACCOUNT, BigInteger.ZERO);
        this.quoteAccounts.put(SYS_FEE_QUOTE_ACCOUNT, BigInteger.ZERO);
    }

    /** Returns the base-asset ledger account ID for a trader ({@code "{acct}_BASE"}). */
    public static String baseAccountId(String accountId) {
        return accountId + "_BASE";
    }

    /** Returns the quote-asset ledger account ID for a trader ({@code "{acct}_QUOTE"}). */
    public static String quoteAccountId(String accountId) {
        return accountId + "_QUOTE";
    }

    /** Returns a defensive copy of the current order book. */
    public OrderBook book() {
        return book.copy();
    }

    public long feeBps() {
        return feeBps;
    }

    /** Registers {@code {accountId}_BASE} and {@code {accountId}_QUOTE} with zero balances. */
    public void registerTrader(String accountId) {
        if (accountId == null || accountId.isEmpty()) {
            throw new MatchingException(
                    MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                    "accountId must not be null or empty");
        }
        String baseId = baseAccountId(accountId);
        String quoteId = quoteAccountId(accountId);
        if (baseAccounts.containsKey(baseId) || quoteAccounts.containsKey(quoteId)) {
            throw new MatchingException(
                    MatchingException.ErrorCode.DUPLICATE_ACCOUNT,
                    "duplicate trader account: " + accountId);
        }
        baseAccounts.put(baseId, BigInteger.ZERO);
        quoteAccounts.put(quoteId, BigInteger.ZERO);
    }

    public boolean hasTrader(String accountId) {
        if (accountId == null || accountId.isEmpty()) {
            return false;
        }
        return baseAccounts.containsKey(baseAccountId(accountId))
                && quoteAccounts.containsKey(quoteAccountId(accountId));
    }

    /** Credits base asset to a trader from {@code sys_omnibus_BASE}. */
    public void depositBase(String accountId, long amountAtomic) {
        depositBase(accountId, BigInteger.valueOf(amountAtomic));
    }

    /** Credits exact {@link BigInteger} base asset to a trader from {@code sys_omnibus_BASE}. */
    public void depositBase(String accountId, BigInteger amountAtomic) {
        Objects.requireNonNull(amountAtomic, "amountAtomic must not be null");
        if (amountAtomic.signum() <= 0) {
            throw new MatchingException(
                    MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                    "deposit amount must be strictly positive");
        }
        String baseId = baseAccountId(accountId);
        BigInteger current = baseAccounts.get(baseId);
        if (accountId == null || current == null) {
            throw new MatchingException(
                    MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                    "unknown trader account: " + accountId);
        }
        baseAccounts.put(baseId, current.add(amountAtomic));
        baseAccounts.put(
                SYS_OMNIBUS_BASE_ACCOUNT,
                baseAccounts.get(SYS_OMNIBUS_BASE_ACCOUNT).subtract(amountAtomic));
    }

    /** Credits quote asset to a trader from {@code sys_omnibus_QUOTE}. */
    public void depositQuote(String accountId, long amountAtomic) {
        depositQuote(accountId, BigInteger.valueOf(amountAtomic));
    }

    /** Credits exact {@link BigInteger} quote asset to a trader from {@code sys_omnibus_QUOTE}. */
    public void depositQuote(String accountId, BigInteger amountAtomic) {
        Objects.requireNonNull(amountAtomic, "amountAtomic must not be null");
        if (amountAtomic.signum() <= 0) {
            throw new MatchingException(
                    MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                    "deposit amount must be strictly positive");
        }
        String quoteId = quoteAccountId(accountId);
        BigInteger current = quoteAccounts.get(quoteId);
        if (accountId == null || current == null) {
            throw new MatchingException(
                    MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                    "unknown trader account: " + accountId);
        }
        quoteAccounts.put(quoteId, current.add(amountAtomic));
        quoteAccounts.put(
                SYS_OMNIBUS_QUOTE_ACCOUNT,
                quoteAccounts.get(SYS_OMNIBUS_QUOTE_ACCOUNT).subtract(amountAtomic));
    }

    /** Submits an order with default {@link SelfTradePolicy#CANCEL_RESTING} and settles atomically. */
    public MatchResult submitOrder(Order order) {
        return submitOrder(order, SelfTradePolicy.CANCEL_RESTING);
    }

    /**
     * Matches an order on a staged book copy, pre-validates cumulative base/quote balances and zero
     * dust leakage across all fills, and commits book and balances atomically.
     */
    public MatchResult submitOrder(Order order, SelfTradePolicy stp) {
        Objects.requireNonNull(order, "order must not be null");
        Objects.requireNonNull(stp, "stp must not be null");

        OrderBook stagedBook = book.copy();
        MatchResult result = stagedBook.submitOrder(order, feeBps, stp);

        if (!result.fills().isEmpty()) {
            Map<String, BigInteger> stagedBase = new LinkedHashMap<>(baseAccounts);
            Map<String, BigInteger> stagedQuote = new LinkedHashMap<>(quoteAccounts);
            applyFillsStaged(result.fills(), order.side(), stagedBase, stagedQuote);

            // Commit staged balances only after every fill and invariant check passes.
            baseAccounts.clear();
            baseAccounts.putAll(stagedBase);
            quoteAccounts.clear();
            quoteAccounts.putAll(stagedQuote);
        }

        this.book = stagedBook;
        return result;
    }

    private static void applyFillsStaged(
            List<Fill> fills,
            Side takerSide,
            Map<String, BigInteger> stagedBase,
            Map<String, BigInteger> stagedQuote) {
        for (Fill fill : fills) {
            if (fill.qtyAtomic() <= 0L
                    || fill.priceTicks() <= 0L
                    || fill.quoteAtomic().signum() <= 0) {
                throw new MatchingException(
                        MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                        "fill quantities and quote notional must be strictly positive");
            }
            if (fill.takerFeeAtomic().signum() < 0
                    || fill.takerFeeAtomic().compareTo(fill.quoteAtomic()) > 0) {
                throw new MatchingException(
                        MatchingException.ErrorCode.OVERFLOW,
                        "invalid taker fee on fill");
            }

            String makerBaseId = baseAccountId(fill.makerAccount());
            String takerBaseId = baseAccountId(fill.takerAccount());
            String makerQuoteId = quoteAccountId(fill.makerAccount());
            String takerQuoteId = quoteAccountId(fill.takerAccount());

            BigInteger makerBaseBal = stagedBase.get(makerBaseId);
            BigInteger takerBaseBal = stagedBase.get(takerBaseId);
            BigInteger makerQuoteBal = stagedQuote.get(makerQuoteId);
            BigInteger takerQuoteBal = stagedQuote.get(takerQuoteId);
            BigInteger feeBal = stagedQuote.get(SYS_FEE_QUOTE_ACCOUNT);

            if (makerBaseBal == null
                    || takerBaseBal == null
                    || makerQuoteBal == null
                    || takerQuoteBal == null
                    || feeBal == null) {
                throw new MatchingException(
                        MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                        "missing trader or fee account during settlement");
            }

            BigInteger qty = BigInteger.valueOf(fill.qtyAtomic());
            BigInteger quote = fill.quoteAtomic();
            BigInteger fee = fill.takerFeeAtomic();

            BigInteger makerBaseDelta;
            BigInteger takerBaseDelta;
            BigInteger buyerQuoteDelta;
            BigInteger sellerQuoteDelta;
            BigInteger makerQuoteDelta;
            BigInteger takerQuoteDelta;

            if (takerSide == Side.BID) {
                makerBaseDelta = qty.negate();
                takerBaseDelta = qty;
                buyerQuoteDelta = quote.add(fee).negate();
                sellerQuoteDelta = quote;
                makerQuoteDelta = sellerQuoteDelta;
                takerQuoteDelta = buyerQuoteDelta;
            } else {
                makerBaseDelta = qty;
                takerBaseDelta = qty.negate();
                buyerQuoteDelta = quote.negate();
                sellerQuoteDelta = quote.subtract(fee);
                makerQuoteDelta = buyerQuoteDelta;
                takerQuoteDelta = sellerQuoteDelta;
            }
            BigInteger feeDelta = fee;

            if (makerBaseDelta.add(takerBaseDelta).signum() != 0
                    || buyerQuoteDelta.add(sellerQuoteDelta).add(feeDelta).signum() != 0) {
                throw new MatchingException(
                        MatchingException.ErrorCode.DUST_LEAKAGE,
                        "double-entry dust leakage detected on fill");
            }

            BigInteger nextMakerBase = makerBaseBal.add(makerBaseDelta);
            BigInteger nextTakerBase = takerBaseBal.add(takerBaseDelta);
            BigInteger nextMakerQuote = makerQuoteBal.add(makerQuoteDelta);
            BigInteger nextTakerQuote = takerQuoteBal.add(takerQuoteDelta);
            BigInteger nextFeeQuote = feeBal.add(feeDelta);

            if (nextMakerBase.signum() < 0
                    || nextTakerBase.signum() < 0
                    || nextMakerQuote.signum() < 0
                    || nextTakerQuote.signum() < 0
                    || nextFeeQuote.signum() < 0) {
                throw new MatchingException(
                        MatchingException.ErrorCode.INSUFFICIENT_BALANCE,
                        "insufficient balance for atomic fill settlement");
            }

            stagedBase.put(makerBaseId, nextMakerBase);
            stagedBase.put(takerBaseId, nextTakerBase);
            stagedQuote.put(makerQuoteId, nextMakerQuote);
            stagedQuote.put(takerQuoteId, nextTakerQuote);
            stagedQuote.put(SYS_FEE_QUOTE_ACCOUNT, nextFeeQuote);
        }
    }

    /** Cancels a resting order by {@code orderId}. */
    public Order cancelOrder(String orderId) {
        return book.cancelOrder(orderId);
    }

    public BigInteger baseBalance(String accountId) {
        BigInteger bal = baseAccounts.get(baseAccountId(accountId));
        if (accountId == null || bal == null) {
            throw new MatchingException(
                    MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                    "unknown trader account: " + accountId);
        }
        return bal;
    }

    public BigInteger quoteBalance(String accountId) {
        BigInteger bal = quoteAccounts.get(quoteAccountId(accountId));
        if (accountId == null || bal == null) {
            throw new MatchingException(
                    MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                    "unknown trader account: " + accountId);
        }
        return bal;
    }

    public BigInteger accountBalance(String rawAccountId) {
        if (baseAccounts.containsKey(rawAccountId)) {
            return baseAccounts.get(rawAccountId);
        }
        if (quoteAccounts.containsKey(rawAccountId)) {
            return quoteAccounts.get(rawAccountId);
        }
        throw new MatchingException(
                MatchingException.ErrorCode.ACCOUNT_NOT_FOUND,
                "unknown ledger account: " + rawAccountId);
    }

    public BigInteger feeBalance() {
        return quoteAccounts.get(SYS_FEE_QUOTE_ACCOUNT);
    }

    public BigInteger omnibusBaseBalance() {
        return baseAccounts.get(SYS_OMNIBUS_BASE_ACCOUNT);
    }

    public BigInteger omnibusQuoteBalance() {
        return quoteAccounts.get(SYS_OMNIBUS_QUOTE_ACCOUNT);
    }

    public BigInteger totalBaseSum() {
        BigInteger sum = BigInteger.ZERO;
        for (BigInteger val : baseAccounts.values()) {
            sum = sum.add(val);
        }
        return sum;
    }

    public BigInteger totalQuoteSum() {
        BigInteger sum = BigInteger.ZERO;
        for (BigInteger val : quoteAccounts.values()) {
            sum = sum.add(val);
        }
        return sum;
    }

    public boolean allTraderBalancesNonNegative() {
        for (Map.Entry<String, BigInteger> entry : baseAccounts.entrySet()) {
            if (!entry.getKey().equals(SYS_OMNIBUS_BASE_ACCOUNT)
                    && entry.getValue().signum() < 0) {
                return false;
            }
        }
        for (Map.Entry<String, BigInteger> entry : quoteAccounts.entrySet()) {
            if (!entry.getKey().equals(SYS_OMNIBUS_QUOTE_ACCOUNT)
                    && entry.getValue().signum() < 0) {
                return false;
            }
        }
        return true;
    }

    public boolean verifyConservation() {
        return allTraderBalancesNonNegative()
                && totalBaseSum().signum() == 0
                && totalQuoteSum().signum() == 0;
    }
}
