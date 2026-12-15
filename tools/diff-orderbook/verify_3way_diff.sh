#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
CORPUS="${1:-$SCRIPT_DIR/corpus_orders.txt}"

if [ ! -f "$CORPUS" ]; then
    echo "error: corpus file not found: $CORPUS" >&2
    exit 1
fi

CPP_DIR="$ROOT/trading/cpp-matching-engine"
CPP_BUILD="$CPP_DIR/build"
CPP_BIN="$CPP_BUILD/cpp_diff_runner"
JAVA_DIR="$ROOT/trading/java-orderbook-target"
JAVA_OUT_DIR="$JAVA_DIR/out"

if [ ! -f "$CPP_BUILD/CMakeCache.txt" ]; then
    cmake -S "$CPP_DIR" -B "$CPP_BUILD" >/dev/null
fi
cmake --build "$CPP_BUILD" --target cpp_diff_runner >/dev/null

mkdir -p "$JAVA_OUT_DIR"
javac -Xlint:all -Werror -d "$JAVA_OUT_DIR" \
    "$JAVA_DIR"/src/main/java/org/goodcryptographers/gcex/*.java

RUST_OUT="$(mktemp)"
CPP_OUT="$(mktemp)"
JAVA_OUT="$(mktemp)"
trap 'rm -f "$RUST_OUT" "$CPP_OUT" "$JAVA_OUT"' EXIT

cargo run --quiet --offline --manifest-path "$ROOT/lab/Cargo.toml" \
    -p matching-engine --example diff_runner -- "$CORPUS" > "$RUST_OUT"
"$CPP_BIN" "$CORPUS" > "$CPP_OUT"
java -cp "$JAVA_OUT_DIR" org.goodcryptographers.gcex.DiffRunner "$CORPUS" > "$JAVA_OUT"

diff -u "$RUST_OUT" "$CPP_OUT"
diff -u "$RUST_OUT" "$JAVA_OUT"

LINE_COUNT="$(wc -l < "$RUST_OUT" | tr -d '[:space:]')"
echo "Compared $LINE_COUNT canonical output lines across Rust, C++17 (ASan/UBSan), and Java 17."
echo "PASS: 3-way Rust / C++17 / Java 17 differential outputs are byte-for-byte identical"
