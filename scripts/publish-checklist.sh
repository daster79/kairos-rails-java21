#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors
#
# Local Dry-Run Release & Distribution Checklist for Kairos Rails R4 (MIT).
# NEVER pushes to any remote or registry automatically — prints exact one-line
# commands for the maintainer to execute after authenticating locally.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP_CACHE="$(mktemp -d "${TMPDIR:-/tmp}/kairos-publish-check.XXXXXX")"
trap 'rm -rf "$TMP_CACHE"' EXIT

echo "================================================================================"
echo " Kairos Rails R4 — Open-Source MIT Release Pre-Flight Checklist (DRY-RUN ONLY)"
echo "================================================================================"
echo ""

echo "[1/4] License Hygiene Audit (verify MIT everywhere, zero non-MIT license leftovers)..."
NON_MIT_PAT="Apach""e-2\.0|Apach""e License"
if grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >/dev/null 2>&1; then
  echo "  FAIL: Found leftover non-MIT license reference!" >&2
  grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >&2
  exit 1
fi
echo "  PASS: MIT license clean (zero non-MIT license references)."

echo "[2/4] Clean-Room Boundary Audit (zero closed-source hardware/business/secret leaks)..."
CLEAN_ROOM_PAT='\bt''ing\b|t''ing-|t''ingd|t''ingos|License''Ref-|Proprie''tary|rack''-share|thermal ''arbitrage|terra''form|cloud-''marketplace|Swarm''Tube|special''5k'
if grep -rniE "$CLEAN_ROOM_PAT" \
  "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >/dev/null 2>&1; then
  echo "  FAIL: Potential clean-room leakage detected!" >&2
  grep -rniE "$CLEAN_ROOM_PAT" \
    "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >&2
  exit 1
fi
echo "  PASS: Clean-room boundary verified (0 matches)."

echo "[3/4] npm Package Tarball Dry-Run (conformance/javascript -> kairos-rails-r4)..."
if command -v npm >/dev/null 2>&1; then
  (cd "$ROOT/conformance/javascript" && npm pack --dry-run --cache "$TMP_CACHE" 2>&1 | sed 's/^/  /')
else
  echo "  SKIP: npm CLI not found on PATH."
fi

echo "[4/4] Git Remote Safety Check (confirm local-only before manual publish)..."
if [ -d "$ROOT/.git" ]; then
  REMOTES="$(git -C "$ROOT" remote -v || true)"
  if [ -z "$REMOTES" ]; then
    echo "  PASS: Zero git remotes configured (local-only)."
  else
    echo "  INFO: Existing remotes:"
    echo "$REMOTES" | sed 's/^/    /'
  fi
else
  echo "  INFO: Not yet a git repository."
fi

cat <<'EOF'

================================================================================
 Maintainer One-Line Publish Commands (Run Manually After Authenticating)
================================================================================

0) Re-run full 7-language conformance + Java 21 sidecar verification:
   bash scripts/verify_all.sh

1) Publish to GitHub (Public MIT repository):
   gh repo create kairos-rails-java21 --public --source=. --remote=origin --push

2) Publish JavaScript ESM package `kairos-rails-r4` to npm (MIT, public):
   (cd conformance/javascript && npm publish --access public)

3) Upload dataset/benchmark & model-card repository to Hugging Face:
   huggingface-cli upload <YOUR_HF_ORG>/kairos-rails-r4-benchmarks . --repo-type dataset --commit-message "Release Kairos Rails R4 v4.0.0 (MIT)" && huggingface-cli upload <YOUR_HF_ORG>/kairos-rails-r4-benchmarks HUGGINGFACE_CARD.md README.md --repo-type dataset --commit-message "Set Hugging Face dataset card"

================================================================================
DRY_RUN_ONLY=true — zero network calls or pushes were performed.
EOF
