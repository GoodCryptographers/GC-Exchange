package org.goodcryptographers.gcex;

import java.math.BigInteger;
import java.util.Objects;

/** Executed match fill with exact BigInteger quote value and taker basis-point fee. */
public record Fill(
        String makerOrderId,
        String takerOrderId,
        String makerAccount,
        String takerAccount,
        long priceTicks,
        long qtyAtomic,
        BigInteger quoteAtomic,
        BigInteger takerFeeAtomic) {

    public Fill {
        Objects.requireNonNull(makerOrderId, "makerOrderId must not be null");
        Objects.requireNonNull(takerOrderId, "takerOrderId must not be null");
        Objects.requireNonNull(makerAccount, "makerAccount must not be null");
        Objects.requireNonNull(takerAccount, "takerAccount must not be null");
        Objects.requireNonNull(quoteAtomic, "quoteAtomic must not be null");
        Objects.requireNonNull(takerFeeAtomic, "takerFeeAtomic must not be null");
    }
}
