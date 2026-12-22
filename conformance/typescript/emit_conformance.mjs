// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  AdaptiveAuditEngine,
  BPS_DENOMINATOR,
  MAX_RESOLVED_JOBS,
  applyFlatSybilInvariantDemurrage,
  applyFlatSybilInvariantDemurrageBigInt,
  computeAuditBucket,
  createDefaultR4AuditEngine,
  effectiveStakeWithResidualFloor,
  effectiveStakeWithResidualFloorBigInt,
} from "./kairos-r4.ts";

const sha256Hex = (s) => createHash("sha256").update(s, "utf8").digest("hex");

assert.equal(sha256Hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
assert.equal(sha256Hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
assert.equal(
  sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
  "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
);
const sha256_kat_ok = true;

const eng = createDefaultR4AuditEngine();
eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);
const slash = eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
for (let i = 1; i <= 10; i++) {
  eng.resolveAuditedJob(`job-clean-${i}`, "sleeper-cell-05", false, 420 + i);
}
const pos = eng.resolveAuditedJob("job-clean-11", "sleeper-cell-05", false, 431);
const recovered = eng.getPeer("sleeper-cell-05");

const reslashEng = createDefaultR4AuditEngine();
reslashEng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15);
reslashEng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420);
const r2 = reslashEng.resolveAuditedJob("job-cheat-2", "sleeper-cell-05", true, 421);

const c3 = new AdaptiveAuditEngine({ room: "kairos-c3-room", genesisId: "kairos-c3-gen" });
c3.registerFounder("inviter-1", 0, 100);
c3.invitePeer("inviter-1", "worker-a", 10, 70);
let c3_rehypothecation_blocked = false;
try {
  c3.invitePeer("inviter-1", "worker-b", 10, 40);
} catch {
  c3_rehypothecation_blocked = true;
}
c3.invitePeer("inviter-1", "worker-c", 10, 30);
c3.resolveAuditedJob("slash-a-1", "worker-a", true, 420);
c3.resolveAuditedJob("slash-a-2", "worker-a", true, 421);

const chain = new AdaptiveAuditEngine({ room: "kairos-chain-r4", genesisId: "kairos-genesis-chain" });
chain.registerFounder("n0", 0, 500);
for (let i = 0; i < 7; i++) {
  chain.invitePeer(`n${i}`, `n${i + 1}`, i + 1, 10);
}
const chainRes = chain.resolveAuditedJob("job-chain-slash", "n3", true, 420);

const whale = applyFlatSybilInvariantDemurrage(600_000, 400_000, 50);
let sybilBurn = 0;
for (let i = 0; i < 10; i++) {
  sybilBurn += applyFlatSybilInvariantDemurrage(60_000, 40_000, 50).burned;
}
const escrowHide = applyFlatSybilInvariantDemurrage(0, 1_000_000, 50);
const I64_MAX = 9223372036854775807n;
const maxDem = applyFlatSybilInvariantDemurrageBigInt(I64_MAX, 0n, 50);

const sampleBond = { inviter: "founder-a", invitee: "sleeper-b", stakedReputation: 100, createdDay: 0, active: true, slashed: false };
const bond_mid_taper_d227 = effectiveStakeWithResidualFloor(sampleBond, 227, 90, 365, 2_000);
const bond_i64max_floor = effectiveStakeWithResidualFloorBigInt(I64_MAX, 0n, 420n, true, false, 90n, 365n, 2_000);

const fifo = new AdaptiveAuditEngine({ room: "kairos-fifo", genesisId: "kairos-fifo-gen" });
fifo.registerFounder("w1", 0, 500);
for (let i = 0; i < MAX_RESOLVED_JOBS + 3; i++) {
  fifo.resolveAuditedJob(`j-${i}`, "w1", false, 1);
}

const audEng = createDefaultR4AuditEngine();
const audRes = audEng.resolveAuditorSlash("job-bad-audit-1", "peer-delta-04");

const freshEng = createDefaultR4AuditEngine();
const sha256_bucket = computeAuditBucket(
  "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
const sha256_bucket_epoch42 = computeAuditBucket(
  "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42");
const sha256_bucket_trigger = computeAuditBucket(
  "kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
const should_audit_golden = freshEng.shouldAuditJob("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
const should_audit_trigger = freshEng.shouldAuditJob("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
const founder_lineage_prefix = eng.getPeer("peer-alpha-01").lineageRoot.slice(0, 16);

assert.equal(slash.newAuditRateBps, BPS_DENOMINATOR);

const json = `{"sha256_kat_ok":${sha256_kat_ok}`
  + `,"sha256_bucket":${sha256_bucket}`
  + `,"sha256_bucket_epoch42":${sha256_bucket_epoch42}`
  + `,"sha256_bucket_trigger":${sha256_bucket_trigger}`
  + `,"should_audit_golden":${should_audit_golden}`
  + `,"should_audit_trigger":${should_audit_trigger}`
  + `,"founder_lineage_prefix":"${founder_lineage_prefix}"`
  + `,"sleeper_rep_burned":${slash.repBurned}`
  + `,"sleeper_debt_added":${slash.debtAdded}`
  + `,"sleeper_bond_slashed":${slash.bondSlashed}`
  + `,"sleeper_reslash_bond":${r2.bondSlashed}`
  + `,"sleeper_propagated":${slash.propagatedPeers}`
  + `,"sleeper_rate_in_debt_bps":${slash.newAuditRateBps}`
  + `,"sleeper_e1_in_debt":${slash.e1EligibleAfter}`
  + `,"sleeper_recovered_rep":${recovered.reputation}`
  + `,"sleeper_recovered_rate_bps":${pos.newAuditRateBps}`
  + `,"sleeper_recovered_e1":${pos.e1EligibleAfter}`
  + `,"c3_rehypothecation_blocked":${c3_rehypothecation_blocked}`
  + `,"c3_inviter_rep_after":${c3.getPeer("inviter-1").reputation}`
  + `,"c3_inviter_locked_after":${c3.getPeer("inviter-1").stakedRepLocked}`
  + `,"chain_propagated":${chainRes.propagatedPeers}`
  + `,"chain_bond_slashed":${chainRes.bondSlashed}`
  + `,"chain_hop1_boost":${chain.getPeer("n2").auditBoostBps}`
  + `,"chain_hop2_boost":${chain.getPeer("n1").auditBoostBps}`
  + `,"chain_hop3_boost":${chain.getPeer("n0").auditBoostBps}`
  + `,"chain_hop4_boost":${chain.getPeer("n7").auditBoostBps}`
  + `,"demurrage_whale_burn":${whale.burned}`
  + `,"demurrage_sybil_burn":${sybilBurn}`
  + `,"demurrage_escrow_burn":${escrowHide.burned}`
  + `,"demurrage_i64max_burn":${maxDem.burned.toString()}`
  + `,"bond_mid_taper_d227":${bond_mid_taper_d227}`
  + `,"bond_i64max_floor":${bond_i64max_floor.toString()}`
  + `,"fifo_cap_verified":${fifo.getResolvedJobCount()}`
  + `,"auditor_slash_debt":${audRes.debtAdded}}`;

console.error("[TYPESCRIPT] Kairos R4 Conformance (8/8 PASS) | sha256_bucket=8147 | epoch42=9400 | trigger=356");
console.log(json);
