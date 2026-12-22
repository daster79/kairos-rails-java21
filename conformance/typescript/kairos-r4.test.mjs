// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import {
  AdaptiveAuditEngine,
  BPS_DENOMINATOR,
  DEFAULT_RESIDUAL_BOND_BPS,
  MAX_JOB_ID_LEN,
  MAX_RESOLVED_JOBS,
  MAX_TREE_FLAG_DEPTH,
  StakedProbationTree,
  applyFlatSybilInvariantDemurrage,
  applyFlatSybilInvariantDemurrageBigInt,
  computeAuditBucket,
  createDefaultR4AuditEngine,
  effectiveStakeWithResidualFloor,
  effectiveStakeWithResidualFloorBigInt,
  sha256DomainHex,
} from "./kairos-r4.ts";

test("Audit C3/C4: persistent reputationDebt bars E1 dispatch, forces 10,000 bps audit, and retires debt first", () => {
  const eng = createDefaultR4AuditEngine();
  eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);

  const before = eng.getPeer("sleeper-cell-05");
  assert.equal(before.reputation, 20);
  assert.equal(before.reputationDebt, 0);
  assert.equal(before.e1DispatchEligible, true);
  assert.equal(before.currentAuditRateBps, 3500);

  // Sleeper cell waits 400 days (past Day 365 taper!) before cheating
  const slash = eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
  assert.equal(slash.verdict, "WORKER_SLASHED");
  assert.equal(slash.repBurned, 20);
  assert.equal(slash.debtAdded, 100);
  assert.equal(slash.bondSlashed, 3); // Permanent 20% residual floor: floor(15 * 2000 / 10000) = 3
  assert.equal(slash.newAuditRateBps, BPS_DENOMINATOR);
  assert.equal(slash.e1EligibleAfter, false);
  assert.equal(eng.isE1DispatchEligible("sleeper-cell-05"), false);
  assert.equal(eng.computeAuditRateBps("sleeper-cell-05"), 10_000);
  assert.equal(eng.getBond("sleeper-cell-05").slashed, true);
  assert.equal(eng.getBond("sleeper-cell-05").active, false);

  assert.throws(() => eng.invitePeer("sleeper-cell-05", "sybil-child-06", 420, 5), /available unencumbered reputation/);

  for (let i = 0; i < 50; i++) {
    assert.equal(eng.shouldAuditJob(`debt-job-${i}`, "sleeper-cell-05", `epoch-${i}`), true);
  }

  for (let i = 1; i <= 9; i++) {
    const clean = eng.resolveAuditedJob(`job-clean-${i}`, "sleeper-cell-05", false, 420 + i);
    assert.equal(clean.verdict, "CLEAN");
    assert.equal(clean.e1EligibleAfter, false);
    assert.equal(clean.newAuditRateBps, BPS_DENOMINATOR);
    const st = eng.getPeer("sleeper-cell-05");
    assert.equal(st.reputation, 0);
    assert.equal(st.reputationDebt, 100 - i * 10);
  }

  const retired = eng.resolveAuditedJob("job-clean-10", "sleeper-cell-05", false, 430);
  assert.equal(retired.e1EligibleAfter, true);
  const st10 = eng.getPeer("sleeper-cell-05");
  assert.equal(st10.reputationDebt, 0);
  assert.equal(st10.reputation, 0);
  assert.equal(st10.graduated, true);
  assert.equal(st10.currentAuditRateBps, BPS_DENOMINATOR);

  const positive = eng.resolveAuditedJob("job-clean-11", "sleeper-cell-05", false, 431);
  assert.equal(positive.e1EligibleAfter, true);
  assert.equal(eng.getPeer("sleeper-cell-05").reputation, 10);
  assert.equal(positive.newAuditRateBps, 800);

  assert.throws(() => eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", false, 432), /already resolved/);
  assert.throws(() => eng.resolveAuditedJob("  job-cheat-1  ", "sleeper-cell-05", false, 432), /already resolved/);
});

test("Round-3 C3: closes reputation rehypothecation and infinite 20% bond re-slashing", () => {
  const eng = new AdaptiveAuditEngine();
  eng.registerFounder("inviter-1", 0, 100);

  eng.invitePeer("inviter-1", "worker-a", 10, 70);
  assert.equal(eng.getPeer("inviter-1").stakedRepLocked, 70);

  assert.throws(() => eng.invitePeer("inviter-1", "worker-b", 10, 40), /available unencumbered reputation/);
  assert.throws(() => eng.invitePeer("inviter-1", "inviter-1", 10, 10), /cannot invite itself/);

  eng.invitePeer("inviter-1", "worker-c", 10, 30);
  assert.equal(eng.getPeer("inviter-1").stakedRepLocked, 100);
  assert.throws(() => eng.invitePeer("inviter-1", "worker-d", 10, 1), /available unencumbered reputation/);

  const s1 = eng.resolveAuditedJob("slash-a-1", "worker-a", true, 420);
  assert.equal(s1.bondSlashed, 14);
  assert.equal(eng.getPeer("inviter-1").reputation, 86);
  assert.equal(eng.getPeer("inviter-1").stakedRepLocked, 30);

  const s2 = eng.resolveAuditedJob("slash-a-2", "worker-a", true, 421);
  assert.equal(s2.bondSlashed, 0);
  assert.equal(eng.getPeer("inviter-1").reputation, 86);
  assert.equal(eng.getPeer("inviter-1").stakedRepLocked, 30);
});

test("Round-3/4/5 H3/H4/H6/M1/L4: bounds, FIFO cap, trimmed IDs, backdate, negative taper, pipe & NUL rejection", () => {
  assert.throws(() => new AdaptiveAuditEngine({ cleanRepGain: 0 }), /must be positive/);
  assert.throws(() => new AdaptiveAuditEngine({ divergenceRepSlash: -5 }), /must be positive/);
  assert.throws(() => new AdaptiveAuditEngine({ residualBondBps: 0 }), /must be positive/);
  assert.throws(() => new AdaptiveAuditEngine({ baseRateBps: 10_001 }), /<= 10000/);
  assert.throws(() => new AdaptiveAuditEngine({ fullBondDays: 200, taperEndDays: 100 }), /taperEndDays/);
  assert.throws(() => new AdaptiveAuditEngine({ room: "bad|room" }), /delimiter/);
  assert.throws(() => new AdaptiveAuditEngine({ room: "bad\0room" }), /NUL/);

  const eng = createDefaultR4AuditEngine();
  eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);

  assert.throws(() => eng.registerFounder("neg-day-founder", -1, 100), /non-negative/);
  assert.throws(() => eng.registerFounder("neg-rep-founder", 0, -10), /non-negative/);
  assert.throws(() => eng.invitePeer("peer-alpha-01", "neg-invitee", -5, 10), /non-negative/);
  assert.throws(() => eng.resolveAuditedJob("job-neg-day", "sleeper-cell-05", false, -1), /non-negative/);

  // Atomic backdate rejection for both divergent AND clean jobs
  assert.throws(() => eng.resolveAuditedJob("job-backdate", "sleeper-cell-05", true, 19), /cannot precede bond\.createdDay/);
  assert.throws(() => eng.resolveAuditedJob("job-backdate-clean", "sleeper-cell-05", false, 19), /cannot precede bond\.createdDay/);
  assert.equal(eng.getPeer("sleeper-cell-05").slashCount, 0);
  assert.equal(eng.getBond("sleeper-cell-05").slashed, false);

  assert.throws(() => eng.resolveAuditedJob("   ", "sleeper-cell-05", false, 25), /empty job_id/);
  assert.throws(() => eng.resolveAuditedJob("job-ok", "   ", false, 25), /empty worker_id/);
  assert.throws(() => eng.resolveAuditedJob("x".repeat(MAX_JOB_ID_LEN + 1), "sleeper-cell-05", false, 25), /exceeds 128/);

  const trimmedRes = eng.resolveAuditedJob("  job-trimmed-1  ", "  peer-alpha-01  ", false, 25);
  assert.equal(trimmedRes.jobId, "job-trimmed-1");
  assert.equal(trimmedRes.workerId, "peer-alpha-01");
  assert.throws(() => eng.resolveAuditedJob("job-trimmed-1", "peer-alpha-01", false, 26), /already resolved/);

  assert.throws(() => eng.shouldAuditJob("job|inject", "peer-alpha-01", "ep"), /delimiter/);
  assert.throws(() => eng.shouldAuditJob("job-1", "peer-alpha|01", "ep"), /delimiter/);
  assert.throws(() => eng.shouldAuditJob("job-1", "peer-alpha-01", "ep|inject"), /delimiter/);
  assert.throws(() => eng.shouldAuditJob("job-1", "peer-alpha-01", "ep\0inject"), /NUL/);

  // Round-4 H6 regression: negative createdDay rejected & negative taper bounds safely yield floor
  const sampleBond = { inviter: "f", invitee: "w", stakedReputation: 100, createdDay: 0, active: true, slashed: false };
  assert.throws(() => effectiveStakeWithResidualFloor({ ...sampleBond, createdDay: -5 }, 10), /non-negative/);
  assert.equal(effectiveStakeWithResidualFloor(sampleBond, 10, -10, -5, 2_000), 20);
  assert.equal(effectiveStakeWithResidualFloor(sampleBond, 10, -10, 0, 2_000), 20);

  // Bounded FIFO eviction at 65,536
  const fifoEng = new AdaptiveAuditEngine();
  fifoEng.registerFounder("w1", 0, 500);
  for (let i = 0; i < MAX_RESOLVED_JOBS + 5; i++) {
    fifoEng.resolveAuditedJob(`j-${i}`, "w1", false, 1);
  }
  assert.equal(fifoEng.getResolvedJobCount(), MAX_RESOLVED_JOBS);
  assert.doesNotThrow(() => fifoEng.resolveAuditedJob("j-0", "w1", false, 2));
  assert.throws(() => fifoEng.resolveAuditedJob(`j-${MAX_RESOLVED_JOBS + 4}`, "w1", false, 2), /already resolved/);
});

test("StakedProbationTree permanent 20% (2,000 bps) residual sleeper-cell floor & INT64_MAX BigInt parity", () => {
  const bond = { inviter: "founder-a", invitee: "sleeper-b", stakedReputation: 100, createdDay: 0, active: true, slashed: false };
  assert.equal(effectiveStakeWithResidualFloor(bond, 0), 100);
  assert.equal(effectiveStakeWithResidualFloor(bond, 90), 100);
  assert.equal(effectiveStakeWithResidualFloor(bond, 227), 60);
  assert.equal(effectiveStakeWithResidualFloor(bond, 365), 20);
  assert.equal(effectiveStakeWithResidualFloor(bond, 420), 20);
  assert.equal(effectiveStakeWithResidualFloor(bond, 3650), 20);
  assert.equal(DEFAULT_RESIDUAL_BOND_BPS, 2_000);

  const I64_MAX = 9223372036854775807n;
  const maxFloor = effectiveStakeWithResidualFloorBigInt(I64_MAX, 0n, 420n, true, false, 90n, 365n, 2_000);
  assert.equal(maxFloor, 1844674407370955161n);
  const maxDayFloor = effectiveStakeWithResidualFloorBigInt(I64_MAX, 0n, I64_MAX, true, false, 90n, 365n, 2_000);
  assert.equal(maxDayFloor, maxFloor);

  const tree = new StakedProbationTree();
  tree.recordInvite("root", "node-1", 10, 50);
  assert.equal(tree.effectiveBondStake("node-1", 100), 50);
  assert.equal(tree.effectiveBondStake("node-1", 500), 10);
});

test("3-hop bidirectional audit elevation propagates 50% / 25% / 12.5% and halts at hop 4", () => {
  assert.equal(MAX_TREE_FLAG_DEPTH, 3);
  const eng = new AdaptiveAuditEngine({ slashAuditBoostBps: 2500 });
  eng.registerFounder("n0", 0, 500);
  for (let i = 0; i < 7; i++) {
    eng.invitePeer(`n${i}`, `n${i + 1}`, i + 1, 10);
  }
  const res = eng.resolveAuditedJob("job-chain-slash", "n3", true, 420);
  assert.equal(res.propagatedPeers, 6);
  assert.equal(res.bondSlashed, 2);
  assert.equal(eng.getPeer("n2").auditBoostBps, 1250);
  assert.equal(eng.getPeer("n4").auditBoostBps, 1250);
  assert.equal(eng.getPeer("n1").auditBoostBps, 625);
  assert.equal(eng.getPeer("n5").auditBoostBps, 625);
  assert.equal(eng.getPeer("n0").auditBoostBps, 312);
  assert.equal(eng.getPeer("n6").auditBoostBps, 312);
  assert.equal(eng.getPeer("n7").auditBoostBps, 0);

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

test("Deterministic SHA-256 audit sampling matches canonical bucket == 8147 vector bit-for-bit", () => {
  const eng = createDefaultR4AuditEngine();
  const room = "kairos-r4-mainnet";
  const genesis = "kairos-genesis-2026-v1";
  const worker = "peer-alpha-01";
  const jobId = "job-deterministic-001";
  const entropy = "epoch-2026-block-26581";

  const rawMsg = `kairos-audit-select-v2|${room}|${genesis}|${jobId}|${worker}|${entropy}`;
  const expectedDigest = createHash("sha256").update(rawMsg, "utf8").digest();
  const expectedBucket = Number(expectedDigest.readBigUInt64BE(0) % 10_000n);

  assert.equal(expectedBucket, 8147);
  assert.equal(computeAuditBucket(room, genesis, jobId, worker, entropy), 8147);
  assert.equal(eng.shouldAuditJob(jobId, worker, entropy), false);

  assert.equal(computeAuditBucket(room, genesis, jobId, worker, "epoch-42"), 9400);
  assert.equal(computeAuditBucket(room, genesis, jobId, worker, "epoch-2026-block-2"), 356);
  assert.equal(eng.shouldAuditJob(jobId, worker, "epoch-2026-block-2"), true);

  let auditedCount = 0;
  for (let i = 0; i < 10_000; i++) {
    if (eng.shouldAuditJob(`job-${i}`, worker, "epoch-sample-test")) {
      auditedCount++;
    }
  }
  assert.ok(auditedCount >= 720 && auditedCount <= 880, `expected ~800/10000, got ${auditedCount}`);

  const expectedLineage = sha256DomainHex("kairos-founder-lineage-v2", `${room}|${worker}`);
  assert.equal(eng.getPeer(worker).lineageRoot, expectedLineage);
  assert.equal(expectedLineage.slice(0, 16), "cea95e4972e6084a");
});

test("Audit H5: flat Sybil-invariant demurrage over (liquid + escrowed) & INT64_MAX BigInt precision", () => {
  const whale = applyFlatSybilInvariantDemurrage(600_000, 400_000, 50);
  assert.equal(whale.burned, 5_000);
  assert.equal(whale.burnedLiquid, 3_000);
  assert.equal(whale.burnedEscrowed, 2_000);

  let sybilBurn = 0;
  for (let i = 0; i < 10; i++) {
    sybilBurn += applyFlatSybilInvariantDemurrage(60_000, 40_000, 50).burned;
  }
  assert.equal(sybilBurn, whale.burned);
  assert.equal(applyFlatSybilInvariantDemurrage(0, 1_000_000, 50).burned, whale.burned);

  const I64_MAX = 9223372036854775807n;
  const i64Dem = applyFlatSybilInvariantDemurrageBigInt(I64_MAX, 0n, 50);
  assert.equal(i64Dem.burned, 46116860184273879n);
  assert.equal(i64Dem.newLiquid, I64_MAX - 46116860184273879n);

  const eng = createDefaultR4AuditEngine();
  const audRes = eng.resolveAuditorSlash("job-bad-audit-1", "peer-delta-04");
  assert.equal(audRes.verdict, "AUDITOR_SLASHED");
  assert.equal(audRes.debtAdded, 100);
  assert.equal(audRes.e1EligibleAfter, false);

  const summary = eng.summary();
  assert.equal(summary.activePeers, 4);
  assert.equal(summary.graduatedPeers, 2);
  assert.equal(summary.barredDebtPeers, 1);
  assert.equal(summary.totalSlashes, 1);
  assert.equal(summary.residualBondFloorBps, 2_000);
  assert.equal(summary.sybilDemurrageBps, 50);
});

test("Round-6 H2/H3/M5/M6/M9/L10: UTF-8 byte cap, NUL rejection, saturation, effectiveBondStake & chronological guards", () => {
  const eng = createDefaultR4AuditEngine();

  // UTF-8 byte-length parity (32 emojis = 128 bytes OK, 33 emojis = 132 bytes rejected) + leading/trailing NUL
  assert.doesNotThrow(() =>
    computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "😀".repeat(32), "peer-alpha-01", "ep"),
  );
  assert.throws(
    () => computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "😀".repeat(33), "peer-alpha-01", "ep"),
    /exceeds 128/,
  );
  assert.throws(() => eng.shouldAuditJob("\0job-1", "peer-alpha-01", "ep"), /NUL/);
  assert.throws(() => eng.shouldAuditJob("job-1\0", "peer-alpha-01", "ep"), /NUL/);
  assert.throws(() => eng.shouldAuditJob("\u0000job-deterministic-001\u0000", "peer-alpha-01", "ep"), /NUL/);

  // M5/M6: direct engine.effectiveBondStake & strict input validation before returning 0
  assert.equal(eng.effectiveBondStake("peer-gamma-03", 420), 20);
  assert.equal(eng.effectiveBondStake("unknown-peer-99", 420), 0);
  assert.throws(() => eng.effectiveBondStake("bad|peer", 420), /delimiter/);
  assert.throws(() => eng.effectiveBondStake("\0peer", 420), /NUL/);
  assert.throws(() => eng.effectiveBondStake("   ", 420), /empty/);
  assert.throws(() => eng.effectiveBondStake("unknown-peer-99", -1), /non-negative/);

  // computeBidirectionalElevation validates originId and avoids 32-bit shift truncation
  const tree = new StakedProbationTree({ maxFlagDepth: 4 });
  tree.recordInvite("a", "b", 0, 10);
  assert.throws(() => tree.computeBidirectionalElevation("bad|origin", 2500), /delimiter/);
  assert.throws(() => tree.computeBidirectionalElevation("\0origin", 2500), /NUL/);
  const bigBoost = tree.computeBidirectionalElevation("a", 0x80000000);
  assert.equal(bigBoost[0].boostBps, 0x40000000);

  // M9: chronological backdate guards (invitePeer & resolveAuditedJob on founders)
  const chrono = new AdaptiveAuditEngine();
  chrono.registerFounder("late-founder", 50, 500);
  assert.throws(() => chrono.invitePeer("late-founder", "early-child", 49, 50), /cannot precede inviter\.joinedDay/);
  assert.equal(chrono.getPeer("late-founder").stakedRepLocked, 0);
  assert.equal(chrono.getPeer("early-child"), undefined);
  assert.throws(() => chrono.resolveAuditedJob("early-clean", "late-founder", false, 49), /cannot precede peer\.joinedDay/);
  assert.throws(() => chrono.resolveAuditedJob("early-slash", "late-founder", true, 49), /cannot precede peer\.joinedDay/);
  assert.equal(chrono.getPeer("late-founder").verifiedJobs, 0);
  assert.equal(chrono.getPeer("late-founder").slashCount, 0);
  assert.equal(chrono.getResolvedJobCount(), 0);
  chrono.invitePeer("late-founder", "valid-child", 50, 50);
  chrono.resolveAuditedJob("early-clean", "late-founder", false, 50);
  assert.equal(chrono.getPeer("late-founder").verifiedJobs, 1);

  // H3: saturation at Number.MAX_SAFE_INTEGER on reputation and reputationDebt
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
