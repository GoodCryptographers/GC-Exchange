package org.goodcryptographers.gcex;

/** Exception thrown on validation, self-trade rejection, overflow, or settlement failure. */
public final class MatchingException extends RuntimeException {
    private static final long serialVersionUID = 1L;

    /** Canonical matching and settlement failure codes aligned with Rust and C++17 engines. */
    public enum ErrorCode {
        NON_POSITIVE_PRICE,
        NON_POSITIVE_QUANTITY,
        OVERFLOW,
        SELF_TRADE_PREVENTED,
        ORDER_NOT_FOUND,
        ACCOUNT_NOT_FOUND,
        DUPLICATE_ACCOUNT,
        INSUFFICIENT_BALANCE,
        DUST_LEAKAGE
    }

    private final ErrorCode errorCode;

    public MatchingException(ErrorCode errorCode, String message) {
        super(message);
        this.errorCode = errorCode;
    }

    public ErrorCode errorCode() {
        return errorCode;
    }
}
