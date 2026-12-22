#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors
#
# Builds the standalone, zero-dependency Java 21 library JARs using pure JDK 21 tools
# (javac, jar, javadoc — zero Maven/network dependencies required):
#   - kairos-rails-java21-4.0.0.jar          (production library + runnable hardened sidecar)
#   - kairos-rails-java21-4.0.0-sources.jar  (auditable Java 21 sources)
#   - kairos-rails-java21-4.0.0-javadoc.jar  (HTML API documentation)
# Then smoke-tests BOTH standalone `java -jar` execution and library import via `-cp`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${VERSION:-4.0.0}"
OUT_DIR="${1:-$ROOT/dist}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kairos-java21-jar.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
  JAVAC_BIN="$JAVA_HOME/bin/javac"
  JAVA_BIN="$JAVA_HOME/bin/java"
  JAR_BIN="$JAVA_HOME/bin/jar"
  JAVADOC_BIN="$JAVA_HOME/bin/javadoc"
elif [ -x "/opt/homebrew/opt/openjdk@21/bin/javac" ]; then
  JAVAC_BIN="/opt/homebrew/opt/openjdk@21/bin/javac"
  JAVA_BIN="/opt/homebrew/opt/openjdk@21/bin/java"
  JAR_BIN="/opt/homebrew/opt/openjdk@21/bin/jar"
  JAVADOC_BIN="/opt/homebrew/opt/openjdk@21/bin/javadoc"
else
  JAVAC_BIN="$(command -v javac)"
  JAVA_BIN="$(command -v java)"
  JAR_BIN="$(command -v jar)"
  JAVADOC_BIN="$(command -v javadoc)"
fi

mkdir -p "$OUT_DIR" "$WORK_DIR/classes/META-INF" "$WORK_DIR/sources/org/kairos/rails" "$WORK_DIR/sources/META-INF" "$WORK_DIR/javadoc"

SRC_ENGINE="$ROOT/java21/src/main/java/org/kairos/rails/KairosR4Engine.java"
SRC_SIDECAR="$ROOT/java21/src/main/java/org/kairos/rails/HardenedNdjsonSidecar.java"

echo "=== [1/4] Compiling standalone Java 21 production library (javac --release 21 -Xlint:all -Werror) ==="
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -d "$WORK_DIR/classes" "$SRC_ENGINE" "$SRC_SIDECAR"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$WORK_DIR/classes/META-INF/"

cat <<EOF > "$WORK_DIR/MANIFEST.MF"
Manifest-Version: 1.0
Implementation-Title: Kairos Java 21 Security Engine (Kairos Rails R4)
Implementation-Version: ${VERSION}
Implementation-Vendor: Kairos Rails Contributors
Automatic-Module-Name: org.kairos.rails
Main-Class: org.kairos.rails.HardenedNdjsonSidecar
SPDX-License-Identifier: MIT
EOF

MAIN_JAR="$OUT_DIR/kairos-rails-java21-${VERSION}.jar"
SOURCES_JAR="$OUT_DIR/kairos-rails-java21-${VERSION}-sources.jar"
JAVADOC_JAR="$OUT_DIR/kairos-rails-java21-${VERSION}-javadoc.jar"

echo "=== [2/4] Packaging production JAR, sources JAR & javadoc JAR ==="
"$JAR_BIN" cfm "$MAIN_JAR" "$WORK_DIR/MANIFEST.MF" -C "$WORK_DIR/classes" .

cp "$SRC_ENGINE" "$SRC_SIDECAR" "$WORK_DIR/sources/org/kairos/rails/"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$WORK_DIR/sources/META-INF/"
"$JAR_BIN" cf "$SOURCES_JAR" -C "$WORK_DIR/sources" .

"$JAVADOC_BIN" --release 21 -Xdoclint:none -quiet -d "$WORK_DIR/javadoc" "$SRC_ENGINE" "$SRC_SIDECAR"
mkdir -p "$WORK_DIR/javadoc/META-INF"
cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$WORK_DIR/javadoc/META-INF/"
"$JAR_BIN" cf "$JAVADOC_JAR" -C "$WORK_DIR/javadoc" .

echo "=== [3/4] Smoke-testing runnable sidecar (java -jar) ==="
SIDE_OUT="$(printf '{"op":"health"}\n{"op":"audit_bucket","job_id":"job-deterministic-001","worker_id":"peer-alpha-01","epoch_entropy":"epoch-2026-block-26581"}\n' \
  | "$JAVA_BIN" -XX:+UseSerialGC -Xms16m -Xmx64m -jar "$MAIN_JAR")"
echo "$SIDE_OUT" | sed 's/^/  [JAR-SIDECAR] /'
echo "$SIDE_OUT" | grep -q '"ok":true'
echo "$SIDE_OUT" | grep -q '"bucket":8147'

echo "=== [4/4] Smoke-testing external library consumer (-cp kairos-rails-java21-${VERSION}.jar) ==="
mkdir -p "$WORK_DIR/consumer"
cat <<'EOF' > "$WORK_DIR/consumer/BankPatchSmoke.java"
import org.kairos.rails.HardenedNdjsonSidecar.P256LowS;
import org.kairos.rails.KairosR4Engine.AdaptiveAuditEngine;
import org.kairos.rails.KairosR4Engine.AuditResolution;
import org.kairos.rails.KairosR4Engine.DemurrageResult;
import org.kairos.rails.KairosR4Engine.SybilInvariantDemurrage;

public final class BankPatchSmoke {
    public static void main(String[] args) throws Exception {
        AdaptiveAuditEngine eng = AdaptiveAuditEngine.createDefaultMesh();
        eng.invitePeer("peer-gamma-03", "sleeper-01", 20L, 15L);
        AuditResolution res = eng.resolveAuditedJob("job-bank-01", "sleeper-01", true, 420L);
        if (res.debtAdded() != 100L || res.bondSlashed() != 3L || res.e1EligibleAfter()) {
            throw new AssertionError("Unexpected R4 resolution: " + res);
        }
        DemurrageResult dem = SybilInvariantDemurrage.apply(600_000L, 400_000L, 50);
        if (dem.burned() != 5_000L) {
            throw new AssertionError("Unexpected demurrage burn: " + dem.burned());
        }
        P256LowS.Identity id = P256LowS.generateIdentity();
        byte[] msg = "bank-tx-100".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        String sig = P256LowS.signLowS("kairos-bank-patch-v1", msg, id.privateKey());
        String highS = P256LowS.makeMalleableHighS(sig);
        if (!P256LowS.verifyLowS("kairos-bank-patch-v1", msg, id.publicKeyBase64Url(), sig)) {
            throw new AssertionError("Low-S verification failed");
        }
        if (P256LowS.verifyLowS("kairos-bank-patch-v1", msg, id.publicKeyBase64Url(), highS)) {
            throw new AssertionError("High-S malleable signature was not rejected");
        }
        System.out.println("  [JAR-LIB] BankPatchSmoke PASS (debt=100, bondSlashed=3, demurrage=5000, P-256 Low-S verified, High-S rejected)");
    }
}
EOF
"$JAVAC_BIN" --release 21 -Xlint:all -Werror -cp "$MAIN_JAR" -d "$WORK_DIR/consumer" "$WORK_DIR/consumer/BankPatchSmoke.java"
"$JAVA_BIN" -cp "$MAIN_JAR:$WORK_DIR/consumer" BankPatchSmoke

echo ""
ls -lh "$MAIN_JAR" "$SOURCES_JAR" "$JAVADOC_JAR"
echo "KAIROS_JAVA21_LIBRARY_BUILD=PASS"
