// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

import test from "node:test";
import assert from "node:assert/strict";
import {
  AdaptiveAuditEngine,
  BPS_DENOMINATOR,
  MAX_JOB_ID_LEN,
  MAX_RESOLVED_JOBS,
  applyFlatSybilInvariantDemurrage,
  applyFlatSybilInvariantDemurrageBigInt,
  computeAuditBucket,
  createDefaultR4AuditEngine,
  effectiveStakeWithResidualFloor,
  effectiveStakeWithResidualFloorBigInt,
  sha256DomainHex,
} from "./index.mjs";

test("ESM JS: persistent reputationDebt, permanent 20% residual sleeper floor, and debt-first recovery", () => {
  const eng = createDefaultR4AuditEngine();
  eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);
  assert.throws(() => eng.resolveAuditedJob("backdate", "sleeper-cell-05", true, 19), /cannot precede/);
  assert.equal(eng.getPeer("sleeper-cell-05").slashCount, 0);

  const slash = eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
  assert.equal(slash.repBurned, 20);
  assert.equal(slash.debtAdded, 100);
  assert.equal(slash.bondSlashed, 3);
  assert.equal(slash.propagatedPeers, 2);
  assert.equal(slash.newAuditRateBps, BPS_DENOMINATOR);
  assert.equal(slash.e1EligibleAfter, false);

  for (let i = 1; i <= 10; i++) {
    eng.resolveAuditedJob(`job-clean-${i}`, "sleeper-cell-05", false, 420 + i);
  }
  assert.equal(eng.getPeer("sleeper-cell-05").reputationDebt, 0);
  assert.equal(eng.getPeer("sleeper-cell-05").currentAuditRateBps, BPS_DENOMINATOR);
  const pos = eng.resolveAuditedJob("job-clean-11", "sleeper-cell-05", false, 431);
  assert.equal(pos.newAuditRateBps, 800);
  assert.equal(pos.e1EligibleAfter, true);
});

test("ESM JS: anti-rehypothecation, single-slash lock, 3-hop chain, FIFO cap & H6 regressions", () => {
  const c3 = new AdaptiveAuditEngine({ room: "kairos-c3-room", genesisId: "kairos-c3-gen" });
  c3.registerFounder("inviter-1", 0, 100);
  c3.invitePeer("inviter-1", "worker-a", 10, 70);
  assert.throws(() => c3.invitePeer("inviter-1", "worker-b", 10, 40), /available unencumbered/);
  c3.invitePeer("inviter-1", "worker-c", 10, 30);
  assert.equal(c3.resolveAuditedJob("s1", "worker-a", true, 420).bondSlashed, 14);
  assert.equal(c3.resolveAuditedJob("s2", "worker-a", true, 421).bondSlashed, 0);
  assert.equal(c3.getPeer("inviter-1").stakedRepLocked, 30);

  assert.throws(() => c3.resolveAuditedJob("x".repeat(MAX_JOB_ID_LEN + 1), "worker-a", false, 422), /exceeds 128/);
  assert.throws(() => c3.shouldAuditJob("a|b", "worker-a", "ep"), /delimiter/);

  const sampleBond = { inviter: "f", invitee: "w", stakedReputation: 100, createdDay: 0, active: true, slashed: false };
  assert.equal(effectiveStakeWithResidualFloor(sampleBond, 227), 60);
  assert.equal(effectiveStakeWithResidualFloor(sampleBond, 10, -10, -5, 2_000), 20);
  assert.throws(() => effectiveStakeWithResidualFloor({ ...sampleBond, createdDay: -1 }, 10), /non-negative/);

  const I64_MAX = 9223372036854775807n;
  assert.equal(effectiveStakeWithResidualFloorBigInt(I64_MAX, 0n, 420n, true, false), 1844674407370955161n);
  assert.equal(applyFlatSybilInvariantDemurrageBigInt(I64_MAX, 0n, 50).burned, 46116860184273879n);
  assert.equal(applyFlatSybilInvariantDemurrage(600_000, 400_000, 50).burned, 5_000);

  const fifo = new AdaptiveAuditEngine();
  fifo.registerFounder("w1", 0, 500);
  for (let i = 0; i < MAX_RESOLVED_JOBS + 3; i++) {
    fifo.resolveAuditedJob(`j-${i}`, "w1", false, 1);
  }
  assert.equal(fifo.getResolvedJobCount(), MAX_RESOLVED_JOBS);

  // Regression: >> 32 JS shift-wrap guard when maxFlagDepth > 31
  const deep = new AdaptiveAuditEngine({ maxTreeFlagDepth: 40 });
  deep.registerFounder("d0", 0, 10_000);
  for (let i = 0; i < 36; i++) {
    deep.probationTree.recordInvite(`d${i}`, `d${i + 1}`, 1, 10);
  }
  const deepTargets = deep.probationTree.computeBidirectionalElevation("d0", 0x40000000);
  assert.equal(deepTargets.length, 30);
  assert.equal(deepTargets[deepTargets.length - 1].depth, 30);
  assert.equal(deepTargets[deepTargets.length - 1].boostBps, 1);
});

test("ESM JS: deterministic SHA-256 golden vectors (8147 / 9400 / 356) and founder lineage", () => {
  assert.equal(
    computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581"),
    8147,
  );
  assert.equal(
    computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42"),
    9400,
  );
  assert.equal(
    computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2"),
    356,
  );
  assert.equal(
    sha256DomainHex("kairos-founder-lineage-v2", "kairos-r4-mainnet|peer-alpha-01").slice(0, 16),
    "cea95e4972e6084a",
  );
});
