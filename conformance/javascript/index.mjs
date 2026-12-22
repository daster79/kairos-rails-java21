/**
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 *
 * Kairos Rails R4 — Zero-Dependency ESM JavaScript Reference Implementation (Node 20+).
 * Bit-for-bit compatible with Java 21, TypeScript, ISO C11, C++20, Go, and Rust.
 */

import { createHash } from "node:crypto";

export const BPS_DENOMINATOR = 10_000;
export const DEFAULT_RESIDUAL_BOND_BPS = 2_000;
export const MAX_TREE_FLAG_DEPTH = 3;
export const MAX_RESOLVED_JOBS = 65_536;
export const MAX_JOB_ID_LEN = 128;

function requireSafeInt(value, label) {
  if (!Number.isSafeInteger(value)) {
    throw new RangeError(`kairos r4: ${label} must be a safe integer (got ${value})`);
  }
  return value;
}

function requireNonNegInt(value, label) {
  requireSafeInt(value, label);
  if (value < 0) {
    throw new RangeError(`kairos r4: ${label} must be non-negative (got ${value})`);
  }
  return value;
}

function requirePositiveInt(value, label) {
  requireSafeInt(value, label);
  if (value <= 0) {
    throw new RangeError(`kairos r4: ${label} must be positive (got ${value})`);
  }
  return value;
}

function requirePositiveBps(value, label) {
  requirePositiveInt(value, label);
  if (value > BPS_DENOMINATOR) {
    throw new RangeError(`kairos r4: ${label} must be <= ${BPS_DENOMINATOR} (got ${value})`);
  }
  return value;
}

function requireCleanId(value, label, maxLen = MAX_JOB_ID_LEN) {
  if (typeof value !== "string") {
    throw new TypeError(`kairos r4: ${label} must be a string`);
  }
  if (value.includes("|") || value.includes("\0")) {
    throw new Error(`kairos r4: ${label} must not contain '|' delimiter or NUL`);
  }
  const trimmed = value.trim();
  if (!trimmed) {
    throw new Error(`kairos r4: empty ${label}`);
  }
  if (Buffer.byteLength(trimmed, "utf8") > maxLen) {
    throw new RangeError(`kairos r4: ${label} exceeds ${maxLen} UTF-8 bytes`);
  }
  return trimmed;
}

function satAddSafeInt(a, b) {
  if (b > 0 && a > Number.MAX_SAFE_INTEGER - b) {
    return Number.MAX_SAFE_INTEGER;
  }
  return Math.min(Number.MAX_SAFE_INTEGER, a + b);
}

function rejectPipeAndNul(value, label) {
  if (typeof value !== "string") {
    throw new TypeError(`kairos r4: ${label} must be a string`);
  }
  if (value.includes("|") || value.includes("\0")) {
    throw new Error(`kairos r4: ${label} must not contain '|' delimiter or NUL`);
  }
}

function clampBps(bps) {
  if (!Number.isFinite(bps)) return 0;
  const n = Math.trunc(bps);
  if (n < 0) return 0;
  if (n > BPS_DENOMINATOR) return BPS_DENOMINATOR;
  return n;
}

export function sha256DomainHex(domain, payload) {
  if (typeof domain !== "string" || !domain || domain.includes("\0")) {
    throw new Error("kairos r4: domain must be non-empty and must not contain NUL bytes");
  }
  const h = createHash("sha256");
  h.update(Buffer.from(domain, "utf8"));
  h.update(Buffer.from([0x00]));
  h.update(typeof payload === "string" ? Buffer.from(payload, "utf8") : payload);
  return h.digest("hex");
}

export function computeAuditBucket(room, genesisId, jobId, workerId, epochEntropy) {
  const r = requireCleanId(room, "room");
  const g = requireCleanId(genesisId, "genesisId");
  const jid = requireCleanId(jobId, "jobId");
  const wid = requireCleanId(workerId, "workerId");
  rejectPipeAndNul(epochEntropy, "epochEntropy");
  const msg = `kairos-audit-select-v2|${r}|${g}|${jid}|${wid}|${epochEntropy}`;
  const digest = createHash("sha256").update(msg, "utf8").digest();
  return Number(digest.readBigUInt64BE(0) % BigInt(BPS_DENOMINATOR));
}

export function effectiveStakeWithResidualFloorBigInt(
  stakedReputation,
  createdDay,
  currentDay,
  active,
  slashed,
  fullBondDays = 90n,
  taperEndDays = 365n,
  residualBondBps = DEFAULT_RESIDUAL_BOND_BPS,
) {
  if (createdDay < 0n) {
    throw new RangeError(`kairos r4: bond.createdDay must be non-negative (got ${createdDay})`);
  }
  if (currentDay < 0n) {
    throw new RangeError(`kairos r4: currentDay must be non-negative (got ${currentDay})`);
  }
  if (currentDay < createdDay) {
    throw new RangeError(
      `kairos r4: currentDay (${currentDay}) cannot precede bond.createdDay (${createdDay})`,
    );
  }
  if (slashed || stakedReputation <= 0n) {
    return 0n;
  }
  const bps = BigInt(clampBps(residualBondBps));
  const floor = (stakedReputation * bps) / BigInt(BPS_DENOMINATOR);
  if (!active) {
    return floor;
  }
  const elapsed = currentDay - createdDay;
  const fullDays = fullBondDays < 0n ? 0n : fullBondDays;
  if (elapsed <= fullDays) {
    return stakedReputation;
  }
  if (taperEndDays <= 0n || taperEndDays <= fullDays || elapsed >= taperEndDays) {
    return floor;
  }
  const span = taperEndDays - fullDays;
  const rem = taperEndDays - elapsed;
  const tapered = floor + ((stakedReputation - floor) * rem) / span;
  return tapered < floor ? floor : tapered;
}

export function effectiveStakeWithResidualFloor(
  bond,
  currentDay,
  fullBondDays = 90,
  taperEndDays = 365,
  residualBondBps = DEFAULT_RESIDUAL_BOND_BPS,
) {
  requireSafeInt(bond.stakedReputation, "bond.stakedReputation");
  requireNonNegInt(bond.createdDay, "bond.createdDay");
  requireNonNegInt(currentDay, "currentDay");
  requireSafeInt(fullBondDays, "fullBondDays");
  requireSafeInt(taperEndDays, "taperEndDays");
  return Number(
    effectiveStakeWithResidualFloorBigInt(
      BigInt(bond.stakedReputation),
      BigInt(bond.createdDay),
      BigInt(currentDay),
      Boolean(bond.active),
      Boolean(bond.slashed),
      BigInt(fullBondDays),
      BigInt(taperEndDays),
      residualBondBps,
    ),
  );
}

export function applyFlatSybilInvariantDemurrageBigInt(liquid, escrowed, demurrageBps) {
  const liq = liquid < 0n ? 0n : liquid;
  const esc = escrowed < 0n ? 0n : escrowed;
  const bps = BigInt(clampBps(demurrageBps));
  if (bps === 0n) {
    return { newLiquid: liq, newEscrowed: esc, burnedLiquid: 0n, burnedEscrowed: 0n, burned: 0n };
  }
  const denom = BigInt(BPS_DENOMINATOR);
  const burnLiq = (liq * bps) / denom;
  const burnEsc = (esc * bps) / denom;
  return {
    newLiquid: liq - burnLiq,
    newEscrowed: esc - burnEsc,
    burnedLiquid: burnLiq,
    burnedEscrowed: burnEsc,
    burned: burnLiq + burnEsc,
  };
}

export function applyFlatSybilInvariantDemurrage(liquidCents, escrowedCents, demurrageBps) {
  requireSafeInt(liquidCents, "liquidCents");
  requireSafeInt(escrowedCents, "escrowedCents");
  const res = applyFlatSybilInvariantDemurrageBigInt(BigInt(liquidCents), BigInt(escrowedCents), demurrageBps);
  if (res.burned > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new RangeError("kairos r4: total demurrage burn exceeds Number.MAX_SAFE_INTEGER");
  }
  return {
    newLiquid: Number(res.newLiquid),
    newEscrowed: Number(res.newEscrowed),
    burnedLiquid: Number(res.burnedLiquid),
    burnedEscrowed: Number(res.burnedEscrowed),
    burned: Number(res.burned),
  };
}

export class StakedProbationTree {
  #parents = new Map();
  #children = new Map();
  #bonds = new Map();

  constructor(opts) {
    const o = opts ?? {};
    this.fullBondDays = requirePositiveInt(o.fullBondDays ?? 90, "fullBondDays");
    this.taperEndDays = requirePositiveInt(o.taperEndDays ?? 365, "taperEndDays");
    if (this.taperEndDays < this.fullBondDays) {
      throw new RangeError("kairos r4: taperEndDays must be >= fullBondDays");
    }
    this.residualBondBps = requirePositiveBps(o.residualBondBps ?? DEFAULT_RESIDUAL_BOND_BPS, "residualBondBps");
    this.maxFlagDepth = requirePositiveInt(o.maxFlagDepth ?? MAX_TREE_FLAG_DEPTH, "maxFlagDepth");
  }

  recordInvite(inviterId, inviteeId, day, stakedReputation) {
    const inviter = requireCleanId(inviterId, "inviter_id");
    const invitee = requireCleanId(inviteeId, "invitee_id");
    if (inviter === invitee) {
      throw new Error("kairos r4: peer cannot invite itself");
    }
    if (this.#bonds.has(invitee)) {
      throw new Error(`kairos r4: invite bond already exists for ${invitee}`);
    }
    requireNonNegInt(day, "day");
    requirePositiveInt(stakedReputation, "stakedReputation");

    this.#parents.set(invitee, inviter);
    const list = this.#children.get(inviter);
    if (list) list.push(invitee);
    else this.#children.set(inviter, [invitee]);

    const bond = { inviter, invitee, stakedReputation, createdDay: day, active: true, slashed: false };
    this.#bonds.set(invitee, bond);
    return { ...bond };
  }

  getBond(inviteeId) {
    const b = this.#bonds.get(inviteeId.trim());
    return b ? { ...b } : undefined;
  }

  getInviter(peerId) {
    return this.#parents.get(peerId.trim());
  }

  getChildren(peerId) {
    return [...(this.#children.get(peerId.trim()) ?? [])];
  }

  effectiveBondStake(inviteeId, currentDay) {
    const id = requireCleanId(inviteeId, "inviteeId");
    requireNonNegInt(currentDay, "currentDay");
    const bond = this.#bonds.get(id);
    if (!bond) return 0;
    return effectiveStakeWithResidualFloor(
      bond,
      currentDay,
      this.fullBondDays,
      this.taperEndDays,
      this.residualBondBps,
    );
  }

  slashBond(inviteeId, currentDay) {
    requireNonNegInt(currentDay, "currentDay");
    const bond = this.#bonds.get(inviteeId.trim());
    if (!bond || bond.slashed) return undefined;
    const effectiveSlashed = effectiveStakeWithResidualFloor(
      bond,
      currentDay,
      this.fullBondDays,
      this.taperEndDays,
      this.residualBondBps,
    );
    bond.slashed = true;
    bond.active = false;
    return { inviter: bond.inviter, effectiveSlashed, originalStake: bond.stakedReputation };
  }

  computeBidirectionalElevation(originId, initialBoostBps) {
    const origin = requireCleanId(originId, "originId");
    const targets = [];
    const visited = new Set([origin]);
    const queue = [{ id: origin, depth: 0 }];
    let head = 0;

    while (head < queue.length) {
      const cur = queue[head++];
      if (cur.depth >= this.maxFlagDepth) continue;
      const nextDepth = cur.depth + 1;
      const boostBps =
        !Number.isFinite(initialBoostBps) || initialBoostBps <= 0
          ? 0
          : Math.floor(initialBoostBps / (2 ** nextDepth));
      if (boostBps <= 0) continue;

      const neighbors = [];
      const parent = this.#parents.get(cur.id);
      if (parent) neighbors.push(parent);
      const kids = this.#children.get(cur.id);
      if (kids) {
        for (const k of kids) neighbors.push(k);
      }
      for (const nb of neighbors) {
        if (visited.has(nb)) continue;
        visited.add(nb);
        targets.push({ peerId: nb, depth: nextDepth, boostBps });
        queue.push({ id: nb, depth: nextDepth });
      }
    }
    return targets;
  }
}

export class AdaptiveAuditEngine {
  #peers = new Map();
  #resolvedJobs = new Map();
  #probationTree;

  constructor(config) {
    const c = config ?? {};
    this.room = requireCleanId(c.room ?? "kairos-r4-mainnet", "room");
    this.genesisId = requireCleanId(c.genesisId ?? "kairos-genesis-2026-v1", "genesisId");
    this.baseRateBps = requirePositiveBps(c.baseRateBps ?? 800, "baseRateBps");
    this.minFloorBps = requirePositiveBps(c.minFloorBps ?? 500, "minFloorBps");
    this.probationRateBps = requirePositiveBps(c.probationRateBps ?? 3_500, "probationRateBps");
    this.cleanRepGain = requirePositiveInt(c.cleanRepGain ?? 10, "cleanRepGain");
    this.divergenceRepSlash = requirePositiveInt(c.divergenceRepSlash ?? 120, "divergenceRepSlash");
    this.slashAuditBoostBps = requirePositiveBps(c.slashAuditBoostBps ?? 2_500, "slashAuditBoostBps");
    this.cleanBoostDecayBps = requirePositiveBps(c.cleanBoostDecayBps ?? 250, "cleanBoostDecayBps");
    this.demurrageBps = requirePositiveBps(c.demurrageBps ?? 50, "demurrageBps");
    this.graduationVerifiedJobs = requirePositiveInt(c.graduationVerifiedJobs ?? 10, "graduationVerifiedJobs");
    this.#probationTree = new StakedProbationTree({
      fullBondDays: c.fullBondDays ?? 90,
      taperEndDays: c.taperEndDays ?? 365,
      residualBondBps: c.residualBondBps ?? DEFAULT_RESIDUAL_BOND_BPS,
      maxFlagDepth: c.maxTreeFlagDepth ?? MAX_TREE_FLAG_DEPTH,
    });
  }

  registerFounder(peerId, day, initialRep) {
    const id = requireCleanId(peerId, "peer_id");
    if (this.#peers.has(id)) throw new Error(`kairos r4: duplicate peer "${id}"`);
    requireNonNegInt(day, "day");
    requireNonNegInt(initialRep, "initialRep");

    const lineageRoot = sha256DomainHex("kairos-founder-lineage-v2", `${this.room}|${id}`);
    const st = {
      peerId: id,
      lineageRoot,
      joinedDay: day,
      reputation: initialRep,
      reputationDebt: 0,
      stakedRepLocked: 0,
      graduated: true,
      consecutiveCleanAudits: 0,
      verifiedJobs: 0,
      slashCount: 0,
      auditBoostBps: 0,
      currentAuditRateBps: 0,
      e1DispatchEligible: true,
    };
    this.#refreshDerived(st);
    this.#peers.set(id, st);
    return { ...st };
  }

  invitePeer(inviterId, inviteeId, day, stakeRep) {
    const inviterKey = requireCleanId(inviterId, "inviter_id");
    const id = requireCleanId(inviteeId, "invitee_id");
    if (inviterKey === id) throw new Error("kairos r4: peer cannot invite itself");
    const inviter = this.#peers.get(inviterKey);
    if (!inviter) throw new Error(`kairos r4: unknown inviter "${inviterKey}"`);
    requireNonNegInt(day, "day");
    requireSafeInt(stakeRep, "stakeRep");
    if (day < inviter.joinedDay) {
      throw new RangeError(`kairos r4: day (${day}) cannot precede inviter.joinedDay (${inviter.joinedDay})`);
    }

    const available = inviter.reputation - inviter.stakedRepLocked;
    if (stakeRep <= 0 || inviter.reputationDebt > 0 || stakeRep > available) {
      throw new Error(
        `kairos r4: inviter lacks available unencumbered reputation to stake invite bond (available=${available}, requested=${stakeRep})`,
      );
    }
    if (this.#peers.has(id)) throw new Error(`kairos r4: duplicate peer "${id}"`);

    this.#probationTree.recordInvite(inviter.peerId, id, day, stakeRep);
    inviter.stakedRepLocked += stakeRep;

    const st = {
      peerId: id,
      invitedBy: inviter.peerId,
      lineageRoot: inviter.lineageRoot,
      joinedDay: day,
      reputation: 20,
      reputationDebt: 0,
      stakedRepLocked: 0,
      graduated: false,
      consecutiveCleanAudits: 0,
      verifiedJobs: 0,
      slashCount: 0,
      auditBoostBps: 0,
      currentAuditRateBps: 0,
      e1DispatchEligible: true,
    };
    this.#refreshDerived(st);
    this.#peers.set(id, st);
    return { ...st };
  }

  getPeer(peerId) {
    const p = this.#peers.get(peerId.trim());
    return p ? { ...p } : undefined;
  }

  getBond(inviteeId) {
    return this.#probationTree.getBond(inviteeId);
  }

  effectiveBondStake(inviteeId, currentDay) {
    return this.#probationTree.effectiveBondStake(inviteeId, currentDay);
  }

  getResolvedJobCount() {
    return this.#resolvedJobs.size;
  }

  computeAuditRateBps(peerId) {
    const id = requireCleanId(peerId, "peer_id");
    const p = this.#peers.get(id);
    if (!p) throw new Error(`kairos r4: unknown peer "${id}"`);
    return this.#computeAuditRate(p);
  }

  isE1DispatchEligible(peerId) {
    const id = requireCleanId(peerId, "peer_id");
    const p = this.#peers.get(id);
    if (!p) throw new Error(`kairos r4: unknown peer "${id}"`);
    return p.reputationDebt === 0;
  }

  shouldAuditJob(jobId, workerId, epochEntropy) {
    const cleanJobId = requireCleanId(jobId, "job_id");
    const cleanWorkerId = requireCleanId(workerId, "worker_id");
    rejectPipeAndNul(epochEntropy, "epochEntropy");
    const rate = this.computeAuditRateBps(cleanWorkerId);
    const bucket = computeAuditBucket(this.room, this.genesisId, cleanJobId, cleanWorkerId, epochEntropy);
    return bucket < rate;
  }

  resolveAuditedJob(jobId, workerId, diverged, currentDay) {
    const cleanJobId = requireCleanId(jobId, "job_id");
    const cleanWorkerId = requireCleanId(workerId, "worker_id");
    requireNonNegInt(currentDay, "currentDay");
    if (this.#resolvedJobs.has(cleanJobId)) {
      throw new Error(`kairos r4: job "${cleanJobId}" already resolved`);
    }
    const p = this.#peers.get(cleanWorkerId);
    if (!p) throw new Error(`kairos r4: unknown worker "${cleanWorkerId}"`);

    const existingBond = this.#probationTree.getBond(cleanWorkerId);
    if (existingBond && currentDay < existingBond.createdDay) {
      throw new RangeError(
        `kairos r4: currentDay (${currentDay}) cannot precede bond.createdDay (${existingBond.createdDay})`,
      );
    }
    if (currentDay < p.joinedDay) {
      throw new RangeError(
        `kairos r4: currentDay (${currentDay}) cannot precede peer.joinedDay (${p.joinedDay})`,
      );
    }

    if (!diverged) {
      this.#recordResolvedJob(cleanJobId, "CLEAN");
      p.verifiedJobs += 1;
      p.consecutiveCleanAudits += 1;
      let gain = this.cleanRepGain;
      if (p.reputationDebt > 0) {
        if (gain >= p.reputationDebt) {
          gain -= p.reputationDebt;
          p.reputationDebt = 0;
        } else {
          p.reputationDebt -= gain;
          gain = 0;
        }
      }
      p.reputation = satAddSafeInt(p.reputation, gain);
      if (p.auditBoostBps > 0) {
        p.auditBoostBps = Math.max(0, p.auditBoostBps - this.cleanBoostDecayBps);
      }
      if (!p.graduated && p.verifiedJobs >= this.graduationVerifiedJobs && p.reputationDebt === 0) {
        p.graduated = true;
      }
      this.#refreshDerived(p);
      return {
        jobId: cleanJobId,
        workerId: cleanWorkerId,
        verdict: "CLEAN",
        repBurned: 0,
        debtAdded: 0,
        bondSlashed: 0,
        propagatedPeers: 0,
        newAuditRateBps: p.currentAuditRateBps,
        e1EligibleAfter: p.e1DispatchEligible,
      };
    }

    this.#recordResolvedJob(cleanJobId, "WORKER_SLASHED");
    p.slashCount += 1;
    p.consecutiveCleanAudits = 0;
    let repBurned = 0;
    let debtAdded = 0;
    if (p.reputation >= this.divergenceRepSlash) {
      repBurned = this.divergenceRepSlash;
      p.reputation -= this.divergenceRepSlash;
    } else {
      repBurned = p.reputation;
      debtAdded = this.divergenceRepSlash - p.reputation;
      p.reputation = 0;
      p.reputationDebt = satAddSafeInt(p.reputationDebt, debtAdded);
    }
    p.auditBoostBps = Math.min(BPS_DENOMINATOR, p.auditBoostBps + this.slashAuditBoostBps);
    this.#refreshDerived(p);

    let bondSlashed = 0;
    const slashed = this.#probationTree.slashBond(cleanWorkerId, currentDay);
    if (slashed) {
      const inv = this.#peers.get(slashed.inviter);
      if (inv) {
        inv.stakedRepLocked = Math.max(0, inv.stakedRepLocked - slashed.originalStake);
        if (slashed.effectiveSlashed > 0) {
          bondSlashed = slashed.effectiveSlashed;
          if (inv.reputation >= bondSlashed) {
            inv.reputation -= bondSlashed;
          } else {
            inv.reputationDebt = satAddSafeInt(inv.reputationDebt, bondSlashed - inv.reputation);
            inv.reputation = 0;
          }
        }
        this.#refreshDerived(inv);
      }
    }

    const targets = this.#probationTree.computeBidirectionalElevation(cleanWorkerId, this.slashAuditBoostBps);
    let propagatedPeers = 0;
    for (const target of targets) {
      const np = this.#peers.get(target.peerId);
      if (!np) continue;
      np.auditBoostBps = Math.min(BPS_DENOMINATOR, np.auditBoostBps + target.boostBps);
      this.#refreshDerived(np);
      propagatedPeers += 1;
    }

    return {
      jobId: cleanJobId,
      workerId: cleanWorkerId,
      verdict: "WORKER_SLASHED",
      repBurned,
      debtAdded,
      bondSlashed,
      propagatedPeers,
      newAuditRateBps: p.currentAuditRateBps,
      e1EligibleAfter: p.e1DispatchEligible,
    };
  }

  resolveAuditorSlash(jobId, auditorId) {
    const cleanJobId = requireCleanId(jobId, "job_id");
    const cleanAuditorId = requireCleanId(auditorId, "auditor_id");
    if (this.#resolvedJobs.has(cleanJobId)) {
      throw new Error(`kairos r4: job "${cleanJobId}" already resolved`);
    }
    const p = this.#peers.get(cleanAuditorId);
    if (!p) throw new Error(`kairos r4: unknown auditor "${cleanAuditorId}"`);

    this.#recordResolvedJob(cleanJobId, "AUDITOR_SLASHED");
    p.slashCount += 1;
    p.consecutiveCleanAudits = 0;
    let repBurned = 0;
    let debtAdded = 0;
    if (p.reputation >= this.divergenceRepSlash) {
      repBurned = this.divergenceRepSlash;
      p.reputation -= this.divergenceRepSlash;
    } else {
      repBurned = p.reputation;
      debtAdded = this.divergenceRepSlash - p.reputation;
      p.reputation = 0;
      p.reputationDebt = satAddSafeInt(p.reputationDebt, debtAdded);
    }
    p.auditBoostBps = Math.min(BPS_DENOMINATOR, p.auditBoostBps + this.slashAuditBoostBps);
    this.#refreshDerived(p);

    return {
      jobId: cleanJobId,
      workerId: cleanAuditorId,
      verdict: "AUDITOR_SLASHED",
      repBurned,
      debtAdded,
      bondSlashed: 0,
      propagatedPeers: 0,
      newAuditRateBps: p.currentAuditRateBps,
      e1EligibleAfter: p.e1DispatchEligible,
    };
  }

  applyDemurrage(liquidCents, escrowedCents) {
    return applyFlatSybilInvariantDemurrage(liquidCents, escrowedCents, this.demurrageBps);
  }

  summary() {
    let graduatedPeers = 0;
    let barredDebtPeers = 0;
    let totalSlashes = 0;
    const samplePeers = [];
    for (const p of this.#peers.values()) {
      if (p.graduated) graduatedPeers += 1;
      if (p.reputationDebt > 0) barredDebtPeers += 1;
      totalSlashes += p.slashCount;
      samplePeers.push({ ...p });
    }
    return {
      room: this.room,
      activePeers: this.#peers.size,
      graduatedPeers,
      barredDebtPeers,
      totalSlashes,
      residualBondFloorBps: this.#probationTree.residualBondBps,
      sybilDemurrageBps: this.demurrageBps,
      samplePeers,
    };
  }

  #recordResolvedJob(jobId, verdict) {
    if (this.#resolvedJobs.size >= MAX_RESOLVED_JOBS) {
      const oldestKey = this.#resolvedJobs.keys().next().value;
      if (oldestKey !== undefined) this.#resolvedJobs.delete(oldestKey);
    }
    this.#resolvedJobs.set(jobId, verdict);
  }

  #computeAuditRate(p) {
    if (p.reputationDebt > 0 || (p.graduated && p.reputation === 0)) {
      return BPS_DENOMINATOR;
    }
    const base = p.graduated ? Math.max(this.baseRateBps, this.minFloorBps) : this.probationRateBps;
    return Math.min(BPS_DENOMINATOR, base + p.auditBoostBps);
  }

  #refreshDerived(p) {
    p.currentAuditRateBps = this.#computeAuditRate(p);
    p.e1DispatchEligible = p.reputationDebt === 0;
  }
}

export function createDefaultR4AuditEngine() {
  const e = new AdaptiveAuditEngine();
  e.registerFounder("peer-alpha-01", 0, 500);
  e.registerFounder("peer-beta-02", 0, 500);
  e.invitePeer("peer-alpha-01", "peer-gamma-03", 10, 100);
  e.invitePeer("peer-beta-02", "peer-delta-04", 30, 80);
  return e;
}
