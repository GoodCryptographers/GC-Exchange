package org.goodcryptographers.gcex;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;

/**
 * 3-way cross-language differential test harness driver for the Java 17 order book and settlement
 * engine. Reads a canonical line-oriented command corpus and emits canonical stdout traces.
 */
public final class DiffRunner {
    private DiffRunner() {}

    private record FillWithSide(Fill fill, Side takerSide) {}

    private static String errorTag(MatchingException.ErrorCode code) {
        return switch (code) {
            case NON_POSITIVE_PRICE -> "INVALID_PRICE";
            case NON_POSITIVE_QUANTITY -> "INVALID_QTY";
            case OVERFLOW -> "OVERFLOW";
            case SELF_TRADE_PREVENTED -> "SELF_TRADE";
            case ORDER_NOT_FOUND -> "ORDER_NOT_FOUND";
            case ACCOUNT_NOT_FOUND -> "ACCOUNT_NOT_FOUND";
            case DUPLICATE_ACCOUNT -> "DUPLICATE_ACCOUNT";
            case INSUFFICIENT_BALANCE -> "INSUFFICIENT_BALANCE";
            case DUST_LEAKAGE -> "DUST_LEAKAGE";
        };
    }

    private static BigInteger computeDustLeaked(
            MatchingEngine engine, List<FillWithSide> executedFills) {
        BigInteger fillResidual = BigInteger.ZERO;
        BigInteger expectedFees = BigInteger.ZERO;

        for (FillWithSide entry : executedFills) {
            Fill fill = entry.fill();
            Side takerSide = entry.takerSide();
            expectedFees = expectedFees.add(fill.takerFeeAtomic());

            BigInteger qty = BigInteger.valueOf(fill.qtyAtomic());
            BigInteger quote = fill.quoteAtomic();
            BigInteger fee = fill.takerFeeAtomic();

            BigInteger makerBaseDelta = (takerSide == Side.BID) ? qty.negate() : qty;
            BigInteger takerBaseDelta = (takerSide == Side.BID) ? qty : qty.negate();
            BigInteger buyerQuoteDelta =
                    (takerSide == Side.BID) ? quote.add(fee).negate() : quote.negate();
            BigInteger sellerQuoteDelta =
                    (takerSide == Side.BID) ? quote : quote.subtract(fee);

            BigInteger baseSum = makerBaseDelta.add(takerBaseDelta);
            BigInteger quoteSum = buyerQuoteDelta.add(sellerQuoteDelta).add(fee);
            fillResidual = fillResidual.add(baseSum.abs()).add(quoteSum.abs());
        }

        BigInteger totalBaseSum = engine.totalBaseSum();
        BigInteger totalQuoteSum = engine.totalQuoteSum();
        BigInteger feeDelta = engine.feeBalance().subtract(expectedFees).abs();

        return fillResidual
                .add(totalBaseSum.abs())
                .add(totalQuoteSum.abs())
                .add(feeDelta);
    }

    private static void run(Path corpusPath) throws IOException {
        List<String> lines = Files.readAllLines(corpusPath, StandardCharsets.UTF_8);

        MatchingEngine engine = null;
        TreeSet<String> accounts = new TreeSet<>();
        List<FillWithSide> executedFills = new ArrayList<>();

        for (int idx = 0; idx < lines.size(); idx++) {
            int lineNum = idx + 1;
            String line = lines.get(idx).trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            String[] tokens = line.split("\\s+");
            String cmd = tokens[0];

            switch (cmd) {
                case "FEE_BPS" -> {
                    if (tokens.length != 2) {
                        throw new IllegalArgumentException("line " + lineNum + ": invalid FEE_BPS");
                    }
                    if (engine != null) {
                        throw new IllegalArgumentException("line " + lineNum + ": duplicate FEE_BPS");
                    }
                    long feeBps = Long.parseLong(tokens[1]);
                    engine = new MatchingEngine(feeBps);
                }
                case "REGISTER" -> {
                    if (tokens.length != 2 || engine == null) {
                        throw new IllegalArgumentException("line " + lineNum + ": invalid REGISTER");
                    }
                    engine.registerTrader(tokens[1]);
                    accounts.add(tokens[1]);
                }
                case "DEPOSIT_BASE" -> {
                    if (tokens.length != 3 || engine == null) {
                        throw new IllegalArgumentException(
                                "line " + lineNum + ": invalid DEPOSIT_BASE");
                    }
                    BigInteger amount = new BigInteger(tokens[2]);
                    engine.depositBase(tokens[1], amount);
                }
                case "DEPOSIT_QUOTE" -> {
                    if (tokens.length != 3 || engine == null) {
                        throw new IllegalArgumentException(
                                "line " + lineNum + ": invalid DEPOSIT_QUOTE");
                    }
                    BigInteger amount = new BigInteger(tokens[2]);
                    engine.depositQuote(tokens[1], amount);
                }
                case "ORDER" -> {
                    if (tokens.length != 7 || engine == null) {
                        throw new IllegalArgumentException("line " + lineNum + ": invalid ORDER");
                    }
                    String orderId = tokens[1];
                    String accountId = tokens[2];
                    Side side =
                            switch (tokens[3]) {
                                case "BID" -> Side.BID;
                                case "ASK" -> Side.ASK;
                                default -> throw new IllegalArgumentException(
                                        "line " + lineNum + ": invalid side '" + tokens[3] + "'");
                            };
                    long priceTicks = Long.parseLong(tokens[4]);
                    long qtyAtomic = Long.parseLong(tokens[5]);
                    long seq = Long.parseUnsignedLong(tokens[6]);

                    Order order = new Order(orderId, accountId, side, priceTicks, qtyAtomic, seq);
                    try {
                        MatchResult res = engine.submitOrder(order);
                        String restingStr =
                                (res.restingOrder() != null)
                                        ? Long.toString(res.restingOrder().qtyAtomic())
                                        : "NONE";
                        System.out.println(
                                "ORDER "
                                        + orderId
                                        + " OK fills="
                                        + res.fills().size()
                                        + " cancelled="
                                        + res.cancelledResting().size()
                                        + " resting="
                                        + restingStr);
                        for (Fill fill : res.fills()) {
                            System.out.println(
                                    "FILL maker="
                                            + fill.makerOrderId()
                                            + " taker="
                                            + fill.takerOrderId()
                                            + " maker_acct="
                                            + fill.makerAccount()
                                            + " taker_acct="
                                            + fill.takerAccount()
                                            + " price="
                                            + fill.priceTicks()
                                            + " qty="
                                            + fill.qtyAtomic()
                                            + " quote="
                                            + fill.quoteAtomic()
                                            + " fee="
                                            + fill.takerFeeAtomic());
                            executedFills.add(new FillWithSide(fill, side));
                        }
                        for (Order cancelled : res.cancelledResting()) {
                            System.out.println("STP_CANCEL " + cancelled.orderId());
                        }
                    } catch (MatchingException ex) {
                        System.out.println("ORDER " + orderId + " ERR " + errorTag(ex.errorCode()));
                    }
                }
                case "CANCEL" -> {
                    if (tokens.length != 2 || engine == null) {
                        throw new IllegalArgumentException("line " + lineNum + ": invalid CANCEL");
                    }
                    String orderId = tokens[1];
                    try {
                        Order removed = engine.cancelOrder(orderId);
                        System.out.println("CANCEL " + orderId + " OK qty=" + removed.qtyAtomic());
                    } catch (MatchingException ex) {
                        System.out.println("CANCEL " + orderId + " ERR " + errorTag(ex.errorCode()));
                    }
                }
                default -> throw new IllegalArgumentException(
                        "line " + lineNum + ": unrecognized command '" + line + "'");
            }
        }

        if (engine == null) {
            throw new IllegalArgumentException("corpus did not contain FEE_BPS");
        }

        for (String acct : accounts) {
            BigInteger baseBal = engine.baseBalance(acct);
            BigInteger quoteBal = engine.quoteBalance(acct);
            System.out.println("BAL " + acct + " base=" + baseBal + " quote=" + quoteBal);
        }

        BigInteger feeBal = engine.feeBalance();
        BigInteger dust = computeDustLeaked(engine, executedFills);
        boolean conservationOk = dust.signum() == 0 && engine.verifyConservation();

        System.out.println("FEE_BAL " + feeBal);
        System.out.println("DUST " + dust);
        System.out.println("CONSERVATION " + (conservationOk ? "OK" : "FAIL"));
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("usage: DiffRunner <corpus_path>");
            System.exit(2);
        }
        try {
            run(Path.of(args[0]));
        } catch (Exception ex) {
            System.err.println("diff_runner error: " + ex.getMessage());
            System.exit(1);
        }
    }
}
