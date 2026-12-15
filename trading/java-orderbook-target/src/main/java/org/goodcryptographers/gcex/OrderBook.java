package org.goodcryptographers.gcex;

import java.math.BigInteger;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;

/**
 * Integer-tick central limit order book enforcing strict price-time ({@code seq} FIFO) priority.
 *
 * <p>All notional and basis-point fee calculations use exact integer ({@code long} and
 * {@link BigInteger}) arithmetic with zero floating-point operations.
 */
public final class OrderBook {
    public static final long BPS_DENOMINATOR = 10_000L;
    public static final BigInteger BIG_BPS_DENOMINATOR = BigInteger.valueOf(BPS_DENOMINATOR);

    private final TreeMap<Long, ArrayDeque<Order>> bids = new TreeMap<>();
    private final TreeMap<Long, ArrayDeque<Order>> asks = new TreeMap<>();

    public OrderBook() {}

    private OrderBook(OrderBook other) {
        copySide(other.bids, this.bids);
        copySide(other.asks, this.asks);
    }

    private static void copySide(
            TreeMap<Long, ArrayDeque<Order>> source,
            TreeMap<Long, ArrayDeque<Order>> target) {
        target.clear();
        for (Map.Entry<Long, ArrayDeque<Order>> entry : source.entrySet()) {
            target.put(entry.getKey(), new ArrayDeque<>(entry.getValue()));
        }
    }

    /** Returns an independent deep copy of this order book. */
    public OrderBook copy() {
        return new OrderBook(this);
    }

    /** Computes exact integer basis-point taker fee: {@code (quoteAtomic * feeBps) / 10_000}. */
    public static BigInteger computeTakerFeeAtomic(BigInteger quoteAtomic, long feeBps) {
        if (quoteAtomic == null || quoteAtomic.signum() < 0 || feeBps < 0 || feeBps > BPS_DENOMINATOR) {
            throw new MatchingException(
                    MatchingException.ErrorCode.OVERFLOW,
                    "invalid quoteAtomic or feeBps: feeBps=" + feeBps);
        }
        return quoteAtomic.multiply(BigInteger.valueOf(feeBps)).divide(BIG_BPS_DENOMINATOR);
    }

    /** Returns the highest-priority resting bid (highest price, earliest {@code seq}). */
    public Optional<Order> bestBid() {
        Map.Entry<Long, ArrayDeque<Order>> best = bids.lastEntry();
        if (best == null || best.getValue().isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(best.getValue().peekFirst());
    }

    /** Returns the highest-priority resting ask (lowest price, earliest {@code seq}). */
    public Optional<Order> bestAsk() {
        Map.Entry<Long, ArrayDeque<Order>> best = asks.firstEntry();
        if (best == null || best.getValue().isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(best.getValue().peekFirst());
    }

    /** Number of active price levels on the bid side. */
    public int bidLevelCount() {
        return bids.size();
    }

    /** Number of active price levels on the ask side. */
    public int askLevelCount() {
        return asks.size();
    }

    /** Total number of resting orders currently on both sides of the book. */
    public int orderCount() {
        int total = 0;
        for (ArrayDeque<Order> queue : bids.values()) {
            total += queue.size();
        }
        for (ArrayDeque<Order> queue : asks.values()) {
            total += queue.size();
        }
        return total;
    }

    /** Looks up a resting order by ID across both book sides. */
    public Optional<Order> getOrder(String orderId) {
        Objects.requireNonNull(orderId, "orderId must not be null");
        for (ArrayDeque<Order> queue : bids.values()) {
            for (Order o : queue) {
                if (o.orderId().equals(orderId)) {
                    return Optional.of(o);
                }
            }
        }
        for (ArrayDeque<Order> queue : asks.values()) {
            for (Order o : queue) {
                if (o.orderId().equals(orderId)) {
                    return Optional.of(o);
                }
            }
        }
        return Optional.empty();
    }

    /** Submits an order using default {@link SelfTradePolicy#CANCEL_RESTING}. */
    public MatchResult submitOrder(Order order, long feeBps) {
        return submitOrder(order, feeBps, SelfTradePolicy.CANCEL_RESTING);
    }

    /**
     * Matches an incoming order against the opposite side and rests any unfilled remainder.
     *
     * <p>Atomic on error: validation failures or {@link SelfTradePolicy#REJECT_TAKER} leave the
     * book completely unmodified.
     */
    public MatchResult submitOrder(Order order, long feeBps, SelfTradePolicy stp) {
        Objects.requireNonNull(order, "order must not be null");
        Objects.requireNonNull(stp, "stp must not be null");

        if (order.priceTicks() <= 0L) {
            throw new MatchingException(
                    MatchingException.ErrorCode.NON_POSITIVE_PRICE,
                    "order price must be strictly positive");
        }
        if (order.qtyAtomic() <= 0L) {
            throw new MatchingException(
                    MatchingException.ErrorCode.NON_POSITIVE_QUANTITY,
                    "order quantity must be strictly positive");
        }
        if (feeBps < 0L || feeBps > BPS_DENOMINATOR) {
            throw new MatchingException(
                    MatchingException.ErrorCode.OVERFLOW,
                    "feeBps out of [0, 10000] bounds: " + feeBps);
        }

        // Stage onto a copy so any rejection leaves this book untouched.
        OrderBook staged = this.copy();
        MatchResult result = staged.applyOrder(order, feeBps, stp);
        copySide(staged.bids, this.bids);
        copySide(staged.asks, this.asks);
        return result;
    }

    private MatchResult applyOrder(Order order, long feeBps, SelfTradePolicy stp) {
        long remainingQty = order.qtyAtomic();
        List<Fill> fills = new ArrayList<>();
        List<Order> cancelledResting = new ArrayList<>();

        while (remainingQty > 0L) {
            TreeMap<Long, ArrayDeque<Order>> oppBook = (order.side() == Side.BID) ? asks : bids;
            Map.Entry<Long, ArrayDeque<Order>> bestEntry =
                    (order.side() == Side.BID) ? oppBook.firstEntry() : oppBook.lastEntry();
            if (bestEntry == null) {
                break;
            }

            long oppPrice = bestEntry.getKey();
            boolean crosses = (order.side() == Side.BID)
                    ? (oppPrice <= order.priceTicks())
                    : (oppPrice >= order.priceTicks());
            if (!crosses) {
                break;
            }

            ArrayDeque<Order> queue = bestEntry.getValue();
            if (queue.isEmpty()) {
                oppBook.remove(oppPrice);
                continue;
            }

            Order maker = queue.peekFirst();
            if (maker.accountId().equals(order.accountId())) {
                if (stp == SelfTradePolicy.CANCEL_RESTING) {
                    cancelledResting.add(queue.pollFirst());
                    if (queue.isEmpty()) {
                        oppBook.remove(oppPrice);
                    }
                    continue;
                }
                throw new MatchingException(
                        MatchingException.ErrorCode.SELF_TRADE_PREVENTED,
                        "self-trade prevented for account " + order.accountId());
            }

            long fillQty = Math.min(remainingQty, maker.qtyAtomic());
            BigInteger quoteAtomic =
                    BigInteger.valueOf(maker.priceTicks()).multiply(BigInteger.valueOf(fillQty));
            BigInteger takerFeeAtomic = computeTakerFeeAtomic(quoteAtomic, feeBps);

            fills.add(new Fill(
                    maker.orderId(),
                    order.orderId(),
                    maker.accountId(),
                    order.accountId(),
                    maker.priceTicks(),
                    fillQty,
                    quoteAtomic,
                    takerFeeAtomic));

            remainingQty -= fillQty;
            long makerRemaining = maker.qtyAtomic() - fillQty;

            queue.pollFirst();
            if (makerRemaining > 0L) {
                // Preserve exact front-of-queue time priority for partially filled maker.
                queue.addFirst(maker.withQtyAtomic(makerRemaining));
            } else if (queue.isEmpty()) {
                oppBook.remove(oppPrice);
            }
        }

        Order restingOrder = null;
        if (remainingQty > 0L) {
            restingOrder = order.withQtyAtomic(remainingQty);
            insertResting(restingOrder);
        }

        return new MatchResult(fills, cancelledResting, restingOrder);
    }

    private void insertResting(Order order) {
        TreeMap<Long, ArrayDeque<Order>> sideMap = (order.side() == Side.BID) ? bids : asks;
        ArrayDeque<Order> queue = sideMap.computeIfAbsent(order.priceTicks(), k -> new ArrayDeque<>());
        Order tail = queue.peekLast();
        if (tail == null || Long.compareUnsigned(tail.seq(), order.seq()) <= 0) {
            queue.addLast(order);
            return;
        }
        ArrayDeque<Order> reordered = new ArrayDeque<>(queue.size() + 1);
        boolean inserted = false;
        for (Order existing : queue) {
            if (!inserted && Long.compareUnsigned(order.seq(), existing.seq()) < 0) {
                reordered.addLast(order);
                inserted = true;
            }
            reordered.addLast(existing);
        }
        if (!inserted) {
            reordered.addLast(order);
        }
        sideMap.put(order.priceTicks(), reordered);
    }

    /** Cancels and removes a resting order by {@code orderId}, pruning empty price levels. */
    public Order cancelOrder(String orderId) {
        Objects.requireNonNull(orderId, "orderId must not be null");
        Order removed = removeFromSide(bids, orderId);
        if (removed != null) {
            return removed;
        }
        removed = removeFromSide(asks, orderId);
        if (removed != null) {
            return removed;
        }
        throw new MatchingException(
                MatchingException.ErrorCode.ORDER_NOT_FOUND,
                "order not found: " + orderId);
    }

    private static Order removeFromSide(TreeMap<Long, ArrayDeque<Order>> sideMap, String orderId) {
        Iterator<Map.Entry<Long, ArrayDeque<Order>>> mapIt = sideMap.entrySet().iterator();
        while (mapIt.hasNext()) {
            Map.Entry<Long, ArrayDeque<Order>> level = mapIt.next();
            ArrayDeque<Order> queue = level.getValue();
            Iterator<Order> qIt = queue.iterator();
            while (qIt.hasNext()) {
                Order candidate = qIt.next();
                if (candidate.orderId().equals(orderId)) {
                    qIt.remove();
                    if (queue.isEmpty()) {
                        mapIt.remove();
                    }
                    return candidate;
                }
            }
        }
        return null;
    }
}
