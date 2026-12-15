package org.goodcryptographers.gcex;

import java.util.Objects;

/** Limit order expressed strictly in integer price ticks and atomic base quantities. */
public record Order(
        String orderId,
        String accountId,
        Side side,
        long priceTicks,
        long qtyAtomic,
        long seq) {

    public Order {
        Objects.requireNonNull(orderId, "orderId must not be null");
        Objects.requireNonNull(accountId, "accountId must not be null");
        Objects.requireNonNull(side, "side must not be null");
    }

    /** Returns a copy of this order with an updated atomic quantity. */
    public Order withQtyAtomic(long newQtyAtomic) {
        return new Order(orderId, accountId, side, priceTicks, newQtyAtomic, seq);
    }
}
