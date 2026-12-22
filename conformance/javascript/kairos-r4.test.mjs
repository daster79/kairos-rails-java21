// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

import test from "node:test";
import assert from "node:assert/strict";
import {
  AdaptiveAuditEngine,
  BPS_DENOMINATOR,
  MAX_JOB_ID_LEN,
  MAX_RESOLVED_JOBS,
  StakedProbationTree,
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
  const deep = new StakedProbationTree({ maxFlagDepth: 40 });
  for (let i = 0; i < 36; i++) {
    deep.recordInvite(`d${i}`, `d${i + 1}`, 1, 10);
  }
  const deepTargets = deep.computeBidirectionalElevation("d0", 0x40000000);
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

test("ESM JS Round-6: private probationTree, null opts, UTF-8 byte cap, saturation, effectiveBondStake & backdate guards", () => {
  // Explicit null options handled cleanly
  const nullEng = new AdaptiveAuditEngine(null);
  assert.equal(nullEng.room, "kairos-r4-mainnet");
  assert.equal(nullEng.probationTree, undefined);
  const nullTree = new StakedProbationTree(null);
  assert.equal(nullTree.fullBondDays, 90);

  // UTF-8 byte-length cap & NUL rejection
  assert.doesNotThrow(() =>
    computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "😀".repeat(32), "peer-alpha-01", "ep"),
  );
  assert.throws(
    () => computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "😀".repeat(33), "peer-alpha-01", "ep"),
    /exceeds 128/,
  );
  assert.throws(() => computeAuditBucket("r", "g", "\0job-1", "w", "ep"), /NUL/);
  assert.throws(() => computeAuditBucket("r", "g", "job-1\0", "w", "ep"), /NUL/);

  // Direct engine.effectiveBondStake & strict validation before unknown-peer return
  const eng = createDefaultR4AuditEngine();
  assert.equal(eng.effectiveBondStake("peer-gamma-03", 420), 20);
  assert.equal(eng.effectiveBondStake("unknown-peer-99", 420), 0);
  assert.throws(() => eng.effectiveBondStake("bad|peer", 420), /delimiter/);
  assert.throws(() => eng.effectiveBondStake("\0peer", 420), /NUL/);
  assert.throws(() => eng.effectiveBondStake("unknown-peer-99", -1), /non-negative/);

  // computeBidirectionalElevation validates originId and avoids 32-bit shift truncation
  nullTree.recordInvite("a", "b", 0, 10);
  assert.throws(() => nullTree.computeBidirectionalElevation("bad|origin", 2500), /delimiter/);
  assert.equal(nullTree.computeBidirectionalElevation("a", 0x80000000)[0].boostBps, 0x40000000);

  // Chronological backdate guards
  const chrono = new AdaptiveAuditEngine();
  chrono.registerFounder("late-founder", 50, 500);
  assert.throws(() => chrono.invitePeer("late-founder", "early-child", 49, 50), /cannot precede inviter\.joinedDay/);
  assert.equal(chrono.getPeer("late-founder").stakedRepLocked, 0);
  assert.throws(() => chrono.resolveAuditedJob("early-clean", "late-founder", false, 49), /cannot precede peer\.joinedDay/);
  assert.throws(() => chrono.resolveAuditedJob("early-slash", "late-founder", true, 49), /cannot precede peer\.joinedDay/);
  chrono.invitePeer("late-founder", "valid-child", 50, 50);
  chrono.resolveAuditedJob("early-clean", "late-founder", false, 50);

  // Saturation at Number.MAX_SAFE_INTEGER
  const satRep = new AdaptiveAuditEngine();
  satRep.registerFounder("whale-rep", 0, Number.MAX_SAFE_INTEGER - 5);
  satRep.resolveAuditedJob("sat-clean-1", "whale-rep", false, 1);
  assert.equal(satRep.getPeer("whale-rep").reputation, Number.MAX_SAFE_INTEGER);

  const satDebt = new AdaptiveAuditEngine({ divergenceRepSlash: Number.MAX_SAFE_INTEGER - 5 });
  satDebt.registerFounder("debt-peer", 0, 0);
  satDebt.resolveAuditedJob("sat-slash-1", "debt-peer", true, 1);
  satDebt.resolveAuditedJob("sat-slash-2", "debt-peer", true, 2);
  assert.equal(satDebt.getPeer("debt-peer").reputationDebt, Number.MAX_SAFE_INTEGER);
});
