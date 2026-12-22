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

echo "[1/5] License Hygiene Audit (verify MIT everywhere, zero non-MIT license leftovers)..."
NON_MIT_PAT="Apach""e-2\.0|Apach""e License"
if grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >/dev/null 2>&1; then
  echo "  FAIL: Found leftover non-MIT license reference!" >&2
  grep -rnE "$NON_MIT_PAT" "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >&2
  exit 1
fi
echo "  PASS: MIT license clean (zero non-MIT license references)."

echo "[2/5] Open-Source Clean-Room & Secret Hygiene Audit (generic patterns + optional EXTRA_CLEAN_ROOM_PAT)..."
CLEAN_ROOM_PAT='LicenseRef-|Proprietary|BEGIN .* PRIVATE KEY|AKIA[0-9A-Z]{16}|/Users/|/home/'
if [ -n "${EXTRA_CLEAN_ROOM_PAT:-}" ]; then
  CLEAN_ROOM_PAT="${CLEAN_ROOM_PAT}|${EXTRA_CLEAN_ROOM_PAT}"
fi
if grep -rniE "$CLEAN_ROOM_PAT" \
  "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >/dev/null 2>&1; then
  echo "  FAIL: Potential clean-room or secret leakage detected!" >&2
  grep -rniE "$CLEAN_ROOM_PAT" \
    "$ROOT" --exclude-dir=.git --exclude="publish-checklist.sh" >&2
  exit 1
fi
echo "  PASS: Open-source clean-room & secret hygiene verified (0 matches)."

echo "[3/5] npm Package Tarball Dry-Run (conformance/javascript -> kairos-rails-r4)..."
if command -v npm >/dev/null 2>&1; then
  (cd "$ROOT/conformance/javascript" && npm pack --dry-run --cache "$TMP_CACHE" 2>&1 | sed 's/^/  /')
else
  echo "  SKIP: npm CLI not found on PATH."
fi

echo "[4/5] Git Remote Safety Check (confirm local-only before manual publish)..."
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

echo "[5/5] Git Working-Tree Cleanliness Check (git status --porcelain)..."
if [ -d "$ROOT/.git" ]; then
  DIRTY="$(git -C "$ROOT" status --porcelain || true)"
  if [ -n "$DIRTY" ]; then
    echo "  FAIL: Working tree is dirty! Commit or clean untracked/modified files before publishing:" >&2
    echo "$DIRTY" | sed 's/^/    /' >&2
    exit 1
  fi
  echo "  PASS: Working tree is clean (git status --porcelain empty)."
else
  echo "  INFO: Not yet a git repository."
fi

cat <<'EOF'

================================================================================
 Maintainer One-Line Publish Commands (Run Manually After Authenticating)
================================================================================

0) Re-run full 8-language conformance + Java 21 sidecar verification:
   bash scripts/verify_all.sh

1) Publish to GitHub (Public MIT repository):
   gh repo create daster79/kairos-rails-java21 --public --source=. --remote=origin --push

2) Publish JavaScript ESM package `kairos-rails-r4` to npm (MIT, public):
   (cd conformance/javascript && npm publish --access public)

3) Upload dataset/benchmark & model-card repository to Hugging Face (tracked files only):
   STAGE="$(mktemp -d)" && git archive --format=tar HEAD | tar -x -C "$STAGE" && cp "$STAGE/HUGGINGFACE_CARD.md" "$STAGE/README.md" && hf upload <YOUR_HF_ORG>/kairos-rails-r4-benchmarks "$STAGE" --repo-type dataset --commit-message "Release Kairos Rails R4 v4.0.0 (MIT)" && rm -rf "$STAGE"
   # Note: use `huggingface-cli upload` in place of `hf upload` on older huggingface_hub installs.

================================================================================
DRY_RUN_ONLY=true — zero network calls or pushes were performed.
EOF
