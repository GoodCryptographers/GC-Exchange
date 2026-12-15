package org.goodcryptographers.gcex;

/** Policy applied when an incoming taker order encounters a resting order from the same account. */
public enum SelfTradePolicy {
    /** Cancel/skip the resting maker order and continue matching. */
    CANCEL_RESTING,
    /** Reject the incoming taker order atomically without mutating the book. */
    REJECT_TAKER
}
