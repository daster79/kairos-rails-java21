#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors
#
# Full 8-Language Verification Suite for Kairos Rails R4 (macOS & Linux):
#   1. Java 21 (javac --release 21 -Xlint:all -Werror) — R4 engine + ODE/EV suite + 32-test Hardened NDJSON Sidecar
#   2. TypeScript (Node 22+ native TS test suite + canonical JSON emitter)
#   3. JavaScript ESM / npm package `kairos-rails-r4` (node --test + npm pack --dry-run + emitter)
#   4. ISO C11 (cc -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   5. C++20 (c++ -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined)
#   6. Go (go vet ./... + go test -race -count=1 ./... + go run .)
#   7. Rust (rustc --test -D warnings + rustc -O -D warnings)
#   8. Python 3 (zero-dependency unittest + canonical JSON emitter)
#   9. 8-Way Byte-for-Byte Canonical JSON Parity Check (diff -u == 0 bytes) + 34/34 vector validation
#  10. Live minimal jlink (java.base,jdk.crypto.ec) micro-runtime build & SunEC sidecar smoke test
set -euo pipefail

export PYTHONDONTWRITEBYTECODE=1

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kairos-rails-r4-verify.XXXXXX")"
trap 'rm -rf "$BUILD_DIR"' EXIT

CC_BIN="${CC:-cc}"
CXX_BIN="${CXX:-c++}"

JAVAC_BIN=""
JAVA_BIN=""
JLINK_BIN=""
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  JAVAC_BIN="$JAVA_HOME/bin/javac"
  JAVA_BIN="$JAVA_HOME/bin/java"
  JLINK_BIN="$JAVA_HOME/bin/jlink"
elif [ -x "/opt/homebrew/opt/openjdk@21/bin/javac" ]; then
  JAVAC_BIN="/opt/homebrew/opt/openjdk@21/bin/javac"
  JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
  JLINK_BIN="/opt/homebrew/opt/openjdk@21/bin/jlink"
elif command -v javac >/dev/null 2>&1; then
  JAVAC_BIN="$(command -v javac)"
  JAVA_BIN="$(command -v java)"
  JLINK_BIN="$(command -v jlink || true)"
else
  echo "ERROR: OpenJDK 21 (javac/java) not found" >&2
  exit 1
fi

echo "=== [1/9] Java 21 (javac --release 21 -Xlint:all -Werror) ==="
mkdir -p "$BUILD_DIR/classes"
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -d "$BUILD_DIR/classes" \
  "$ROOT/java21/src/main/java/org/kairos/rails/KairosR4Engine.java" \
  "$ROOT/java21/src/main/java/org/kairos/rails/HardenedNdjsonSidecar.java" \
  "$ROOT/java21/src/main/java/org/kairos/rails/KairosR4TestSuite.java" \
  "$ROOT/java21/src/main/java/org/kairos/rails/HardenedNdjsonSidecarTest.java"

"$JAVA_BIN" -cp "$BUILD_DIR/classes" org.kairos.rails.KairosR4TestSuite --bench > "$BUILD_DIR/java21.json"
"$JAVA_BIN" -cp "$BUILD_DIR/classes" org.kairos.rails.HardenedNdjsonSidecarTest

echo ""
echo "=== [2/9] TypeScript (Node 22+ native TS test suite & conformance emitter) ==="
node --test "$ROOT/conformance/typescript/kairos-r4.test.mjs"
node "$ROOT/conformance/typescript/emit_conformance.mjs" > "$BUILD_DIR/ts.json"

echo ""
echo "=== [3/9] JavaScript ESM / npm package kairos-rails-r4 (node --test + npm pack --dry-run) ==="
node --test "$ROOT/conformance/javascript/kairos-r4.test.mjs"
node "$ROOT/conformance/javascript/emit_conformance.mjs" > "$BUILD_DIR/js.json"
if command -v npm >/dev/null 2>&1; then
  (cd "$ROOT/conformance/javascript" && npm pack --dry-run --cache "$BUILD_DIR/npm-cache" 2>&1 | sed 's/^/  [npm] /')
fi

echo ""
echo "=== [4/9] ISO C11 (${CC_BIN} -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CC_BIN" -std=c11 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/conformance/c11/kairos_r4.c" -o "$BUILD_DIR/kairos_r4_c11"
"$BUILD_DIR/kairos_r4_c11" > "$BUILD_DIR/c11.json"

echo ""
echo "=== [5/9] C++20 (${CXX_BIN} -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined) ==="
"$CXX_BIN" -std=c++20 -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
  "$ROOT/conformance/cpp/kairos_r4.cpp" -o "$BUILD_DIR/kairos_r4_cpp"
"$BUILD_DIR/kairos_r4_cpp" > "$BUILD_DIR/cpp.json"

echo ""
echo "=== [6/9] Go (go vet ./... + go test -race -count=1 ./... + go run .) ==="
(cd "$ROOT/conformance/go" && go vet ./... && go test -race -count=1 ./...)
(cd "$ROOT/conformance/go" && go run .) > "$BUILD_DIR/go.json"

echo ""
echo "=== [7/9] Rust (rustc --test -D warnings & rustc -O -D warnings) ==="
rustc --test -D warnings "$ROOT/conformance/rust/kairos_r4.rs" -o "$BUILD_DIR/kairos_r4_rs_test"
"$BUILD_DIR/kairos_r4_rs_test"
rustc -O -D warnings "$ROOT/conformance/rust/kairos_r4.rs" -o "$BUILD_DIR/kairos_r4_rs"
"$BUILD_DIR/kairos_r4_rs" > "$BUILD_DIR/rust.json"

echo ""
echo "=== [8/9] Python 3 (zero-dependency unittest + canonical conformance emitter) ==="
python3 -m unittest discover -s "$ROOT/conformance/python" -v
python3 "$ROOT/conformance/python/emit_conformance.py" > "$BUILD_DIR/py.json"

echo ""
echo "=== [9/9] 8-Language Byte-for-Byte Canonical JSON Parity Check (diff -u == 0 bytes) ==="
for lang in ts js c11 cpp go rust py; do
  if ! diff -u "$BUILD_DIR/java21.json" "$BUILD_DIR/${lang}.json"; then
    echo "ERROR: Parity mismatch between java21 and ${lang}!" >&2
    exit 1
  fi
  echo "  [OK] java21.json == ${lang}.json (diff -u: 0 bytes)"
done

python3 -c '
import hashlib, json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    vectors = json.load(f)
with open(sys.argv[2], "rb") as f:
    raw = f.read()
actual = json.loads(raw.decode("utf-8"))
exp = vectors["expected_canonical_conformance_output"]
if set(actual.keys()) != set(exp.keys()):
    missing = sorted(set(exp.keys()) - set(actual.keys()))
    extra = sorted(set(actual.keys()) - set(exp.keys()))
    sys.stderr.write(f"Key set mismatch: missing={missing}, extra={extra}\n")
    sys.exit(1)
for k, v in exp.items():
    av = actual[k]
    if type(av) is not type(v) or av != v:
        sys.stderr.write(
            f"Vector mismatch on {k}: expected={v!r} ({type(v).__name__}), "
            f"actual={av!r} ({type(av).__name__})\n"
        )
        sys.exit(1)
digest = hashlib.sha256(raw).hexdigest()
print(f"  [OK] Canonical JSON matches conformance/vectors/kairos_r4_vectors.json ({len(exp)}/{len(exp)} exact arbitrary-precision fields)")
print(f"  [OK] Canonical JSON digest: {digest} ({len(raw)} bytes)")
' "$ROOT/conformance/vectors/kairos_r4_vectors.json" "$BUILD_DIR/java21.json"

if [ -n "$JLINK_BIN" ] && [ -x "$JLINK_BIN" ]; then
  echo ""
  echo "=== [Bonus] Minimal jlink Runtime Verification (java.base,jdk.crypto.ec) ==="
  "$JLINK_BIN" \
    --add-modules java.base,jdk.crypto.ec \
    --strip-debug \
    --no-man-pages \
    --no-header-files \
    --compress=zip-9 \
    --output "$BUILD_DIR/jre-mini"
  JLINK_SIZE="$(du -sh "$BUILD_DIR/jre-mini" | awk '{print $1}')"
  SIDE_OUT="$(printf '{"op":"health"}\n{"op":"audit_bucket","job_id":"job-deterministic-001","worker_id":"peer-alpha-01","epoch_entropy":"epoch-2026-block-26581"}\n' \
    | "$BUILD_DIR/jre-mini/bin/java" -XX:+UseSerialGC -Xms16m -Xmx64m -cp "$BUILD_DIR/classes" org.kairos.rails.HardenedNdjsonSidecar)"
  echo "  [OK] jlink (java.base,jdk.crypto.ec) local uncompressed size: $JLINK_SIZE"
  echo "$SIDE_OUT" | sed 's/^/  [SIDECAR] /'
  echo "$SIDE_OUT" | grep -q '"bucket":8147'
  echo "  [OK] Live jlink SunEC + Kairos R4 sidecar smoke test PASS"
  rm -rf "$BUILD_DIR/jre-mini"
fi

echo ""
echo "KAIROS_RAILS_R4_VERIFY_ALL=PASS (8/8 Languages: Java 21 + TS + JS/ESM + C11 + C++20 + Go + Rust + Python 3 100% byte-for-byte parity)"
