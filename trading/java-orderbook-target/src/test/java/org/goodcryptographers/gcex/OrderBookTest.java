package org.goodcryptographers.gcex;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Standalone Java 17 test suite for {@link OrderBook} and {@link MatchingEngine} verifying
 * 3-way parity with Rust ({@code matching-engine}) and C++17 ({@code cpp-matching-engine}).
 */
public final class OrderBookTest {

    private record ExecutedFill(Fill fill, Side takerSide) {}

    @FunctionalInterface
    private interface TestRunnable {
        void run();
    }

    private record TestCase(String name, TestRunnable fn) {}

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void checkEquals(Object actual, Object expected, String message) {
        if (actual == null ? expected != null : !actual.equals(expected)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void checkErrorCode(MatchingException.ErrorCode expected, Runnable action, String msg) {
        try {
            action.run();
        } catch (MatchingException ex) {
            checkEquals(ex.errorCode(), expected, msg);
            return;
        }
        throw new AssertionError(msg + " (expected MatchingException." + expected + ", but succeeded)");
    }

    private static Order makeOrder(
            String id, String account, Side side, long priceTicks, long qtyAtomic, long seq) {
        return new Order(id, account, side, priceTicks, qtyAtomic, seq);
    }

    private static boolean verifyMatchPriceTimePriority(
            OrderBook bookBefore, Order incoming, MatchResult actual) {
        OrderBook sim = bookBefore.copy();
        MatchResult expected = sim.submitOrder(incoming, 0L, SelfTradePolicy.CANCEL_RESTING);

        if (expected.fills().size() != actual.fills().size()
                || !expected.cancelledResting().equals(actual.cancelledResting())
                || (expected.restingOrder() == null
                        ? actual.restingOrder() != null
                        : !expected.restingOrder().equals(actual.restingOrder()))) {
            return false;
        }

        for (int i = 0; i < expected.fills().size(); i++) {
            Fill e = expected.fills().get(i);
            Fill a = actual.fills().get(i);
            if (!e.makerOrderId().equals(a.makerOrderId())
                    || !e.takerOrderId().equals(a.takerOrderId())
                    || !e.makerAccount().equals(a.makerAccount())
                    || !e.takerAccount().equals(a.takerAccount())
                    || e.priceTicks() != a.priceTicks()
                    || e.qtyAtomic() != a.qtyAtomic()
                    || !e.quoteAtomic().equals(a.quoteAtomic())
                    || a.makerAccount().equals(a.takerAccount())) {
                return false;
            }
        }
        return true;
    }

    private static BigInteger computeDustLeakedAtomic(
            MatchingEngine engine, List<ExecutedFill> executedFills) {
        BigInteger fillResidual = BigInteger.ZERO;
        BigInteger expectedFees = BigInteger.ZERO;

        for (ExecutedFill entry : executedFills) {
            Fill f = entry.fill();
            Side takerSide = entry.takerSide();
            expectedFees = expectedFees.add(f.takerFeeAtomic());

            BigInteger qty = BigInteger.valueOf(f.qtyAtomic());
            BigInteger makerBaseDelta = (takerSide == Side.BID) ? qty.negate() : qty;
            BigInteger takerBaseDelta = makerBaseDelta.negate();
            BigInteger baseSum = makerBaseDelta.add(takerBaseDelta);

            BigInteger buyerQuoteDelta = (takerSide == Side.BID)
                    ? f.quoteAtomic().add(f.takerFeeAtomic()).negate()
                    : f.quoteAtomic().negate();
            BigInteger sellerQuoteDelta = (takerSide == Side.BID)
                    ? f.quoteAtomic()
                    : f.quoteAtomic().subtract(f.takerFeeAtomic());
            BigInteger feeDelta = f.takerFeeAtomic();
            BigInteger quoteSum = buyerQuoteDelta.add(sellerQuoteDelta).add(feeDelta);

            fillResidual = fillResidual.add(baseSum.abs()).add(quoteSum.abs());
        }

        BigInteger baseSum = engine.totalBaseSum();
        BigInteger quoteSum = engine.totalQuoteSum();
        BigInteger feeDiff = engine.feeBalance().subtract(expectedFees);

        return fillResidual.add(baseSum.abs()).add(quoteSum.abs()).add(feeDiff.abs());
    }

    private static void testPriceTimeFifoPriority() {
        OrderBook book = new OrderBook();
        book.submitOrder(makeOrder("a1", "m1", Side.ASK, 100, 10, 1), 0);
        book.submitOrder(makeOrder("a2", "m2", Side.ASK, 100, 10, 2), 0);
        book.submitOrder(makeOrder("a3", "m3", Side.ASK, 99, 5, 3), 0);

        // Bid at 101 for 20 must fill a3 (99) -> a1 (100, seq 1) -> 5 of a2 (100, seq 2).
        MatchResult res = book.submitOrder(makeOrder("b1", "taker", Side.BID, 101, 20, 4), 10);
        checkEquals(res.fills().size(), 3, "expected 3 fills");

        checkEquals(res.fills().get(0).makerOrderId(), "a3", "fill 0 maker");
        checkEquals(res.fills().get(0).priceTicks(), 99L, "fill 0 price");
        checkEquals(res.fills().get(0).qtyAtomic(), 5L, "fill 0 qty");

        checkEquals(res.fills().get(1).makerOrderId(), "a1", "fill 1 maker");
        checkEquals(res.fills().get(1).priceTicks(), 100L, "fill 1 price");
        checkEquals(res.fills().get(1).qtyAtomic(), 10L, "fill 1 qty");

        checkEquals(res.fills().get(2).makerOrderId(), "a2", "fill 2 maker");
        checkEquals(res.fills().get(2).priceTicks(), 100L, "fill 2 price");
        checkEquals(res.fills().get(2).qtyAtomic(), 5L, "fill 2 qty");
        check(res.restingOrder() == null, "taker fully filled");

        Order bestAsk = book.bestAsk().orElseThrow();
        checkEquals(bestAsk.orderId(), "a2", "remaining best ask");
        checkEquals(bestAsk.qtyAtomic(), 5L, "remaining best ask qty");

        // Bid side prioritizes highest price first, then earliest seq (even if inserted out-of-order).
        OrderBook bidBook = new OrderBook();
        bidBook.submitOrder(makeOrder("b_low", "u1", Side.BID, 95, 5, 1), 0);
        bidBook.submitOrder(makeOrder("b_hi_late", "u2", Side.BID, 105, 5, 10), 0);
        bidBook.submitOrder(makeOrder("b_hi_early", "u3", Side.BID, 105, 5, 5), 0);

        Order bestBid = bidBook.bestBid().orElseThrow();
        checkEquals(bestBid.orderId(), "b_hi_early", "highest price + earliest seq wins bestBid");
    }

    private static void testPartialFillsAndRestingRemainder() {
        OrderBook book = new OrderBook();
        book.submitOrder(makeOrder("b1", "alice", Side.BID, 500, 12, 1), 0);
        book.submitOrder(makeOrder("b2", "bob", Side.BID, 500, 10, 2), 0);

        MatchResult r1 = book.submitOrder(makeOrder("s1", "carol", Side.ASK, 500, 7, 3), 0);
        checkEquals(r1.fills().size(), 1, "r1 fill count");
        checkEquals(r1.fills().get(0).makerOrderId(), "b1", "r1 maker");
        checkEquals(r1.fills().get(0).qtyAtomic(), 7L, "r1 qty");
        checkEquals(book.bestBid().orElseThrow().orderId(), "b1", "b1 keeps queue head");
        checkEquals(book.bestBid().orElseThrow().qtyAtomic(), 5L, "b1 remaining qty");

        MatchResult r2 = book.submitOrder(makeOrder("s2", "dave", Side.ASK, 490, 8, 4), 0);
        checkEquals(r2.fills().size(), 2, "r2 fill count");
        checkEquals(r2.fills().get(0).makerOrderId(), "b1", "r2 fill 0 maker");
        checkEquals(r2.fills().get(0).qtyAtomic(), 5L, "r2 fill 0 qty");
        checkEquals(r2.fills().get(0).priceTicks(), 500L, "r2 fill 0 price");
        checkEquals(r2.fills().get(1).makerOrderId(), "b2", "r2 fill 1 maker");
        checkEquals(r2.fills().get(1).qtyAtomic(), 3L, "r2 fill 1 qty");
        checkEquals(book.bestBid().orElseThrow().orderId(), "b2", "b2 now best bid");
        checkEquals(book.bestBid().orElseThrow().qtyAtomic(), 7L, "b2 remaining qty");

        MatchResult r3 = book.submitOrder(makeOrder("s3", "dave", Side.ASK, 500, 15, 5), 0);
        checkEquals(r3.fills().size(), 1, "r3 fill count");
        checkEquals(r3.fills().get(0).qtyAtomic(), 7L, "r3 fill qty");
        check(r3.restingOrder() != null, "s3 rests remainder");
        checkEquals(r3.restingOrder().qtyAtomic(), 8L, "s3 resting qty");
        check(book.bestBid().isEmpty(), "bids exhausted");
        checkEquals(book.bestAsk().orElseThrow().orderId(), "s3", "s3 best ask");
        checkEquals(book.bestAsk().orElseThrow().qtyAtomic(), 8L, "s3 best ask qty");
    }

    private static void testCancelAndEmptyLevelPruning() {
        OrderBook book = new OrderBook();
        book.submitOrder(makeOrder("b1", "alice", Side.BID, 100, 10, 1), 0);
        book.submitOrder(makeOrder("b2", "carol", Side.BID, 100, 5, 2), 0);
        book.submitOrder(makeOrder("a1", "bob", Side.ASK, 110, 10, 3), 0);

        Order cancelledB1 = book.cancelOrder("b1");
        checkEquals(cancelledB1.orderId(), "b1", "cancelled b1");
        checkEquals(book.bidLevelCount(), 1, "bid level remains while b2 rests");
        checkEquals(book.bestBid().orElseThrow().orderId(), "b2", "b2 promoted to front");

        Order cancelledB2 = book.cancelOrder("b2");
        checkEquals(cancelledB2.orderId(), "b2", "cancelled b2");
        checkEquals(book.bidLevelCount(), 0, "empty bid level pruned");
        check(book.bestBid().isEmpty(), "no best bid after pruning");
        checkEquals(book.orderCount(), 1, "only ask remains");

        checkErrorCode(
                MatchingException.ErrorCode.ORDER_NOT_FOUND,
                () -> book.cancelOrder("b1"),
                "re-cancelling b1");
        checkErrorCode(
                MatchingException.ErrorCode.ORDER_NOT_FOUND,
                () -> book.cancelOrder("missing"),
                "cancelling unknown order");

        Order cancelledA1 = book.cancelOrder("a1");
        checkEquals(cancelledA1.orderId(), "a1", "cancelled a1");
        checkEquals(book.askLevelCount(), 0, "empty ask level pruned");
        checkEquals(book.orderCount(), 0, "book empty");
    }

    private static void testSelfTradePrevention() {
        OrderBook book = new OrderBook();
        book.submitOrder(makeOrder("a1", "alice", Side.ASK, 100, 5, 1), 0);
        book.submitOrder(makeOrder("a2", "bob", Side.ASK, 100, 6, 2), 0);

        // REJECT_TAKER leaves book completely intact.
        checkErrorCode(
                MatchingException.ErrorCode.SELF_TRADE_PREVENTED,
                () -> book.submitOrder(
                        makeOrder("b_rej", "alice", Side.BID, 100, 8, 3),
                        0,
                        SelfTradePolicy.REJECT_TAKER),
                "REJECT_TAKER must throw SELF_TRADE_PREVENTED");
        checkEquals(book.orderCount(), 2, "book unchanged after REJECT_TAKER");
        checkEquals(book.bestAsk().orElseThrow().orderId(), "a1", "a1 still best ask");

        // CANCEL_RESTING cancels alice's resting ask and fills against bob's ask.
        MatchResult res = book.submitOrder(
                makeOrder("b1", "alice", Side.BID, 100, 8, 4),
                0,
                SelfTradePolicy.CANCEL_RESTING);
        checkEquals(res.cancelledResting().size(), 1, "one resting order cancelled");
        checkEquals(res.cancelledResting().get(0).orderId(), "a1", "cancelled order is a1");
        checkEquals(res.fills().size(), 1, "one fill against bob");
        checkEquals(res.fills().get(0).makerOrderId(), "a2", "filled against a2");
        checkEquals(res.fills().get(0).makerAccount(), "bob", "filled maker is bob");
        checkEquals(res.fills().get(0).qtyAtomic(), 6L, "fill qty");
        check(res.restingOrder() != null, "remainder rests on bid side");
        checkEquals(res.restingOrder().qtyAtomic(), 2L, "resting bid qty");
        checkEquals(book.bestBid().orElseThrow().orderId(), "b1", "b1 is best bid");
        check(book.bestAsk().isEmpty(), "ask side empty");
    }

    private static void testOverflowAndBoundsSafetyNearLongMax() {
        OrderBook book = new OrderBook();
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_PRICE,
                () -> book.submitOrder(makeOrder("o1", "a", Side.BID, 0, 10, 1), 0),
                "zero price rejected");
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_PRICE,
                () -> book.submitOrder(makeOrder("o2", "a", Side.BID, -5, 10, 2), 0),
                "negative price rejected");
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_PRICE,
                () -> book.submitOrder(makeOrder("o2b", "a", Side.BID, Long.MIN_VALUE, 10, 2), 0),
                "Long.MIN_VALUE price rejected");
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                () -> book.submitOrder(makeOrder("o3", "a", Side.BID, 10, 0, 3), 0),
                "zero qty rejected");
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                () -> book.submitOrder(makeOrder("o4", "a", Side.BID, 10, -1, 4), 0),
                "negative qty rejected");
        checkErrorCode(
                MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                () -> book.submitOrder(makeOrder("o4b", "a", Side.BID, 10, Long.MIN_VALUE, 4), 0),
                "Long.MIN_VALUE qty rejected");
        checkErrorCode(
                MatchingException.ErrorCode.OVERFLOW,
                () -> book.submitOrder(makeOrder("o5", "a", Side.BID, 10, 10, 5), -1),
                "negative feeBps rejected");
        checkErrorCode(
                MatchingException.ErrorCode.OVERFLOW,
                () -> book.submitOrder(makeOrder("o6", "a", Side.BID, 10, 10, 6), 10_001),
                "feeBps > 10000 rejected");

        // Near Long.MAX_VALUE: BigInteger computes exact product (2^63 - 1)^2 and fee without 64-bit overflow.
        BigInteger maxLong = BigInteger.valueOf(Long.MAX_VALUE);
        BigInteger expectedNotional = maxLong.multiply(maxLong);
        BigInteger expectedFee15 =
                expectedNotional.multiply(BigInteger.valueOf(15)).divide(BigInteger.valueOf(10_000));

        OrderBook hugeBook = new OrderBook();
        hugeBook.submitOrder(makeOrder("a_huge", "maker", Side.ASK, Long.MAX_VALUE, Long.MAX_VALUE, 1), 15);
        MatchResult hugeRes = hugeBook.submitOrder(
                makeOrder("b_huge", "taker", Side.BID, Long.MAX_VALUE, Long.MAX_VALUE, 2), 15);
        checkEquals(hugeRes.fills().size(), 1, "huge fill count");
        checkEquals(hugeRes.fills().get(0).quoteAtomic(), expectedNotional, "exact BigInteger notional");
        checkEquals(hugeRes.fills().get(0).takerFeeAtomic(), expectedFee15, "exact BigInteger fee");

        // Engine-level atomic settlement with BigInteger balances at Long.MAX_VALUE scale.
        MatchingEngine hugeEngine = new MatchingEngine(15);
        hugeEngine.registerTrader("maker");
        hugeEngine.registerTrader("taker");
        hugeEngine.depositBase("maker", Long.MAX_VALUE);
        hugeEngine.depositQuote("taker", expectedNotional.add(expectedFee15));
        hugeEngine.submitOrder(makeOrder("ae", "maker", Side.ASK, Long.MAX_VALUE, Long.MAX_VALUE, 1));
        MatchResult hugeEngineRes = hugeEngine.submitOrder(
                makeOrder("be", "taker", Side.BID, Long.MAX_VALUE, Long.MAX_VALUE, 2));
        checkEquals(hugeEngineRes.fills().get(0).quoteAtomic(), expectedNotional, "engine exact notional");
        checkEquals(hugeEngine.feeBalance(), expectedFee15, "engine exact fee balance");
        checkEquals(hugeEngine.quoteBalance("taker"), BigInteger.ZERO, "taker exact quote drained");
        checkEquals(hugeEngine.quoteBalance("maker"), expectedNotional, "maker exact quote credited");
        check(hugeEngine.verifyConservation(), "conservation holds at Long.MAX_VALUE^2 scale");

        // Insufficient balance rejects atomically without mutating book or balances.
        MatchingEngine engine = new MatchingEngine(25);
        engine.registerTrader("alice");
        engine.registerTrader("bob");
        engine.depositBase("alice", 10);
        engine.depositQuote("bob", 500); // Too small for 100 * 10 + fee.

        engine.submitOrder(makeOrder("a1", "alice", Side.ASK, 100, 10, 1));
        checkErrorCode(
                MatchingException.ErrorCode.INSUFFICIENT_BALANCE,
                () -> engine.submitOrder(makeOrder("b1", "bob", Side.BID, 100, 10, 2)),
                "insufficient quote balance rejected");
        checkEquals(engine.book().orderCount(), 1, "book untouched on insufficient balance");
        checkEquals(engine.baseBalance("alice"), BigInteger.valueOf(10), "alice base unchanged");
        checkEquals(engine.baseBalance("bob"), BigInteger.ZERO, "bob base unchanged");
        checkEquals(engine.quoteBalance("bob"), BigInteger.valueOf(500), "bob quote unchanged");
        checkEquals(engine.quoteBalance("alice"), BigInteger.ZERO, "alice quote unchanged");
        check(engine.verifyConservation(), "conservation holds after rejection");
    }

    private static void testCrossLanguageReferenceVectors() {
        // Vector 1: feeBps = 15, Maker Ask price=50000, qty=10, Taker Bid price=50000, qty=4
        // -> quote=200000, fee=300, buyer quote delta -200300, seller quote delta +200000,
        // fee delta +300, dust 0, remaining ask 6.
        {
            MatchingEngine engine = new MatchingEngine(15);
            engine.registerTrader("seller");
            engine.registerTrader("buyer");

            BigInteger initSellerBase = BigInteger.valueOf(100);
            BigInteger initBuyerQuote = BigInteger.valueOf(1_000_000);
            engine.depositBase("seller", initSellerBase);
            engine.depositQuote("buyer", initBuyerQuote);

            engine.submitOrder(makeOrder("ask-1", "seller", Side.ASK, 50_000, 10, 1));
            MatchResult res = engine.submitOrder(makeOrder("bid-1", "buyer", Side.BID, 50_000, 4, 2));
            checkEquals(res.fills().size(), 1, "vector 1 fill count");
            check(res.restingOrder() == null, "vector 1 taker fully filled");

            Fill fill = res.fills().get(0);
            checkEquals(fill.priceTicks(), 50_000L, "vector 1 price");
            checkEquals(fill.qtyAtomic(), 4L, "vector 1 qty");
            checkEquals(fill.quoteAtomic(), BigInteger.valueOf(200_000), "vector 1 quote");
            checkEquals(fill.takerFeeAtomic(), BigInteger.valueOf(300), "vector 1 fee");

            BigInteger buyerQuoteDelta = engine.quoteBalance("buyer").subtract(initBuyerQuote);
            BigInteger sellerQuoteDelta = engine.quoteBalance("seller");
            BigInteger feeDelta = engine.feeBalance();
            BigInteger dust = buyerQuoteDelta.add(sellerQuoteDelta).add(feeDelta);

            checkEquals(buyerQuoteDelta, BigInteger.valueOf(-200_300), "buyer quote delta");
            checkEquals(sellerQuoteDelta, BigInteger.valueOf(200_000), "seller quote delta");
            checkEquals(feeDelta, BigInteger.valueOf(300), "fee delta");
            checkEquals(dust, BigInteger.ZERO, "zero quote dust");

            BigInteger sellerBaseDelta = engine.baseBalance("seller").subtract(initSellerBase);
            BigInteger buyerBaseDelta = engine.baseBalance("buyer");
            checkEquals(sellerBaseDelta, BigInteger.valueOf(-4), "seller base delta");
            checkEquals(buyerBaseDelta, BigInteger.valueOf(4), "buyer base delta");
            checkEquals(sellerBaseDelta.add(buyerBaseDelta), BigInteger.ZERO, "zero base dust");

            Order bestAsk = engine.book().bestAsk().orElseThrow();
            checkEquals(bestAsk.qtyAtomic(), 6L, "remaining ask qty");
            check(engine.verifyConservation(), "vector 1 conservation");
        }

        // Vector 2: Rust exact_fee_rounding_and_atomic_settlement_zero_dust (feeBps = 33).
        {
            MatchingEngine engine = new MatchingEngine(33);
            engine.registerTrader("alice");
            engine.registerTrader("bob");
            engine.depositBase("alice", 100);
            engine.depositQuote("alice", 10_000);
            engine.depositBase("bob", 100);
            engine.depositQuote("bob", 10_000);

            // Case 1: Taker Bid. quote = 101 * 3 = 303, fee = (303 * 33) / 10000 = 0.
            engine.submitOrder(makeOrder("a1", "alice", Side.ASK, 101, 3, 1));
            MatchResult r1 = engine.submitOrder(makeOrder("b1", "bob", Side.BID, 101, 3, 2));
            checkEquals(r1.fills().get(0).quoteAtomic(), BigInteger.valueOf(303), "case 1 quote");
            checkEquals(r1.fills().get(0).takerFeeAtomic(), BigInteger.ZERO, "case 1 fee");
            checkEquals(engine.feeBalance(), BigInteger.ZERO, "case 1 sys_fee_QUOTE");
            checkEquals(engine.quoteBalance("alice"), BigInteger.valueOf(10_303), "case 1 alice quote");
            checkEquals(engine.quoteBalance("bob"), BigInteger.valueOf(9_697), "case 1 bob quote");

            // Case 2: Taker Ask. quote = 250 * 5 = 1250, fee = (1250 * 33) / 10000 = 4.
            engine.submitOrder(makeOrder("b2", "bob", Side.BID, 250, 5, 3));
            MatchResult r2 = engine.submitOrder(makeOrder("a2", "alice", Side.ASK, 250, 5, 4));
            checkEquals(r2.fills().get(0).quoteAtomic(), BigInteger.valueOf(1_250), "case 2 quote");
            checkEquals(r2.fills().get(0).takerFeeAtomic(), BigInteger.valueOf(4), "case 2 fee");
            checkEquals(engine.quoteBalance("bob"), BigInteger.valueOf(9_697 - 1_250), "case 2 bob quote");
            checkEquals(engine.quoteBalance("alice"), BigInteger.valueOf(10_303 + 1_246), "case 2 alice quote");
            checkEquals(engine.feeBalance(), BigInteger.valueOf(4), "case 2 sys_fee_QUOTE");
            checkEquals(engine.baseBalance("alice"), BigInteger.valueOf(92), "case 2 alice base");
            checkEquals(engine.baseBalance("bob"), BigInteger.valueOf(108), "case 2 bob base");
            check(engine.verifyConservation(), "vector 2 conservation");
        }
    }

    private static void test200OrderDeterministicSeededSimulation() {
        Random rng = new Random(20261214L);
        MatchingEngine engine = new MatchingEngine(25);

        String[] traders = {"trader_0", "trader_1", "trader_2", "trader_3"};
        for (String trader : traders) {
            engine.registerTrader(trader);
            engine.depositBase(trader, 10_000_000L);
            engine.depositQuote(trader, 100_000_000_000L);
        }

        List<String> activeOrderIds = new ArrayList<>();
        List<ExecutedFill> executedFills = new ArrayList<>();
        long seq = 1L;
        int ordersProcessed = 0;

        Order[] warmup = {
            makeOrder("ord-w1", traders[0], Side.ASK, 1000, 30, seq++),
            makeOrder("ord-w2", traders[1], Side.ASK, 1000, 40, seq++),
            makeOrder("ord-w3", traders[0], Side.BID, 1000, 15, seq++),
        };

        for (Order ord : warmup) {
            OrderBook before = engine.book();
            MatchResult res = engine.submitOrder(ord);
            ordersProcessed++;
            check(verifyMatchPriceTimePriority(before, ord, res), "warmup priority failed: " + ord.orderId());

            for (Order c : res.cancelledResting()) {
                activeOrderIds.remove(c.orderId());
            }
            if (res.restingOrder() != null) {
                activeOrderIds.add(res.restingOrder().orderId());
            }
            OrderBook after = engine.book();
            for (Fill f : res.fills()) {
                if (after.getOrder(f.makerOrderId()).isEmpty()) {
                    activeOrderIds.remove(f.makerOrderId());
                }
                executedFills.add(new ExecutedFill(f, ord.side()));
            }
        }

        for (int step = 0; step < 200; step++) {
            if (!activeOrderIds.isEmpty() && rng.nextInt(5) == 0) {
                int pick = rng.nextInt(activeOrderIds.size());
                int lastIdx = activeOrderIds.size() - 1;
                String cancelId = activeOrderIds.get(pick);
                activeOrderIds.set(pick, activeOrderIds.get(lastIdx));
                activeOrderIds.remove(lastIdx);
                Order cancelled = engine.cancelOrder(cancelId);
                checkEquals(cancelled.orderId(), cancelId, "cancelled order id mismatch");
            }

            String trader = traders[rng.nextInt(traders.length)];
            Side side = (rng.nextInt(2) == 0) ? Side.BID : Side.ASK;
            long priceTicks = 995L + rng.nextInt(11);
            long qtyAtomic = 1L + rng.nextInt(60);
            long currentSeq = seq++;

            Order ord = makeOrder(
                    "ord-sim-" + step + "-" + currentSeq,
                    trader,
                    side,
                    priceTicks,
                    qtyAtomic,
                    currentSeq);

            OrderBook before = engine.book();
            MatchResult res = engine.submitOrder(ord);
            ordersProcessed++;
            check(verifyMatchPriceTimePriority(before, ord, res), "sim priority failed at step " + step);

            for (Order c : res.cancelledResting()) {
                activeOrderIds.remove(c.orderId());
            }
            if (res.restingOrder() != null) {
                activeOrderIds.add(res.restingOrder().orderId());
            }
            OrderBook after = engine.book();
            for (Fill f : res.fills()) {
                if (after.getOrder(f.makerOrderId()).isEmpty()) {
                    activeOrderIds.remove(f.makerOrderId());
                }
                executedFills.add(new ExecutedFill(f, side));
            }

            check(engine.allTraderBalancesNonNegative(), "negative trader/fee balance at step " + step);
            check(engine.verifyConservation(), "conservation failed at step " + step);
            checkEquals(
                    computeDustLeakedAtomic(engine, executedFills),
                    BigInteger.ZERO,
                    "dust leaked at step " + step);
        }

        checkEquals(ordersProcessed, 203, "total orders processed");
        check(!executedFills.isEmpty(), "expected fills in 200-order sim");
        check(engine.feeBalance().signum() > 0, "expected positive fee balance");
        check(engine.verifyConservation(), "final conservation check");
        checkEquals(computeDustLeakedAtomic(engine, executedFills), BigInteger.ZERO, "final zero dust");
    }

    public static void main(String[] args) {
        List<TestCase> tests = List.of(
                new TestCase("price_time_fifo_priority", OrderBookTest::testPriceTimeFifoPriority),
                new TestCase(
                        "partial_fills_and_resting_remainder",
                        OrderBookTest::testPartialFillsAndRestingRemainder),
                new TestCase(
                        "cancel_and_empty_level_pruning",
                        OrderBookTest::testCancelAndEmptyLevelPruning),
                new TestCase("self_trade_prevention", OrderBookTest::testSelfTradePrevention),
                new TestCase(
                        "overflow_and_bounds_safety_near_long_max",
                        OrderBookTest::testOverflowAndBoundsSafetyNearLongMax),
                new TestCase(
                        "cross_language_reference_vectors",
                        OrderBookTest::testCrossLanguageReferenceVectors),
                new TestCase(
                        "200_order_deterministic_seeded_simulation",
                        OrderBookTest::test200OrderDeterministicSeededSimulation));

        int failed = 0;
        for (TestCase tc : tests) {
            try {
                tc.fn().run();
                System.out.println("[PASS] " + tc.name());
            } catch (Throwable t) {
                failed++;
                System.err.println("[FAIL] " + tc.name() + ": " + t.getMessage());
                t.printStackTrace(System.err);
            }
        }

        if (failed != 0) {
            System.err.println(failed + " test(s) failed");
            System.exit(1);
        }
        System.out.println("All " + tests.size() + " tests passed");
    }
}
