package org.goodcryptographers.gcex;

import java.util.List;

/** Outcome of processing an incoming limit order against the order book. */
public record MatchResult(
        List<Fill> fills,
        List<Order> cancelledResting,
        Order restingOrder) {

    public MatchResult {
        fills = List.copyOf(fills);
        cancelledResting = List.copyOf(cancelledResting);
    }
}
