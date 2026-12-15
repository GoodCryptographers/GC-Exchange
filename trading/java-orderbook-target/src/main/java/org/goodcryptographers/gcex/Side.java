package org.goodcryptographers.gcex;

/** Order side on the central limit order book. */
public enum Side {
    BID,
    ASK;

    /** Returns the opposite book side. */
    public Side opposite() {
        return this == BID ? ASK : BID;
    }
}
