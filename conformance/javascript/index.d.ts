// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

export declare const BPS_DENOMINATOR: number;
export declare const DEFAULT_RESIDUAL_BOND_BPS: number;
export declare const MAX_TREE_FLAG_DEPTH: number;
export declare const MAX_RESOLVED_JOBS: number;
export declare const MAX_JOB_ID_LEN: number;

export type AuditVerdict = "CLEAN" | "WORKER_SLASHED" | "AUDITOR_SLASHED";

export interface PeerAuditState {
  peerId: string;
  invitedBy?: string;
  lineageRoot: string;
  joinedDay: number;
  reputation: number;
  reputationDebt: number;
  stakedRepLocked: number;
  graduated: boolean;
  consecutiveCleanAudits: number;
  verifiedJobs: number;
  slashCount: number;
  auditBoostBps: number;
  currentAuditRateBps: number;
  e1DispatchEligible: boolean;
}

export interface InviteBond {
  inviter: string;
  invitee: string;
  stakedReputation: number;
  createdDay: number;
  active: boolean;
  slashed: boolean;
}

export interface AuditResolution {
  jobId: string;
  workerId: string;
  verdict: AuditVerdict;
  repBurned: number;
  debtAdded: number;
  bondSlashed: number;
  propagatedPeers: number;
  newAuditRateBps: number;
  e1EligibleAfter: boolean;
}

export interface DemurrageResult {
  newLiquid: number;
  newEscrowed: number;
  burnedLiquid: number;
  burnedEscrowed: number;
  burned: number;
}

export interface BigIntDemurrageResult {
  newLiquid: bigint;
  newEscrowed: bigint;
  burnedLiquid: bigint;
  burnedEscrowed: bigint;
  burned: bigint;
}

export interface TreeElevationTarget {
  peerId: string;
  depth: number;
  boostBps: number;
}

export interface R4AuditSummary {
  room: string;
  activePeers: number;
  graduatedPeers: number;
  barredDebtPeers: number;
  totalSlashes: number;
  residualBondFloorBps: number;
  sybilDemurrageBps: number;
  samplePeers: PeerAuditState[];
}

export interface AdaptiveAuditConfig {
  room?: string;
  genesisId?: string;
  baseRateBps?: number;
  minFloorBps?: number;
  probationRateBps?: number;
  cleanRepGain?: number;
  divergenceRepSlash?: number;
  slashAuditBoostBps?: number;
  cleanBoostDecayBps?: number;
  residualBondBps?: number;
  fullBondDays?: number;
  taperEndDays?: number;
  demurrageBps?: number;
  graduationVerifiedJobs?: number;
  maxTreeFlagDepth?: number;
}

export declare function sha256DomainHex(domain: string, payload: Uint8Array | string): string;
export declare function computeAuditBucket(
  room: string,
  genesisId: string,
  jobId: string,
  workerId: string,
  epochEntropy: string,
): number;
export declare function effectiveStakeWithResidualFloorBigInt(
  stakedReputation: bigint,
  createdDay: bigint,
  currentDay: bigint,
  active: boolean,
  slashed: boolean,
  fullBondDays?: bigint,
  taperEndDays?: bigint,
  residualBondBps?: number,
): bigint;
export declare function effectiveStakeWithResidualFloor(
  bond: Readonly<InviteBond>,
  currentDay: number,
  fullBondDays?: number,
  taperEndDays?: number,
  residualBondBps?: number,
): number;
export declare function applyFlatSybilInvariantDemurrageBigInt(
  liquid: bigint,
  escrowed: bigint,
  demurrageBps: number,
): BigIntDemurrageResult;
export declare function applyFlatSybilInvariantDemurrage(
  liquidCents: number,
  escrowedCents: number,
  demurrageBps: number,
): DemurrageResult;

export declare class StakedProbationTree {
  readonly fullBondDays: number;
  readonly taperEndDays: number;
  readonly residualBondBps: number;
  readonly maxFlagDepth: number;
  constructor(opts?: {
    fullBondDays?: number;
    taperEndDays?: number;
    residualBondBps?: number;
    maxFlagDepth?: number;
  } | null);
  recordInvite(inviterId: string, inviteeId: string, day: number, stakedReputation: number): InviteBond;
  getBond(inviteeId: string): InviteBond | undefined;
  getInviter(peerId: string): string | undefined;
  getChildren(peerId: string): readonly string[];
  effectiveBondStake(inviteeId: string, currentDay: number): number;
  slashBond(
    inviteeId: string,
    currentDay: number,
  ): { inviter: string; effectiveSlashed: number; originalStake: number } | undefined;
  computeBidirectionalElevation(originId: string, initialBoostBps: number): TreeElevationTarget[];
}

export declare class AdaptiveAuditEngine {
  readonly room: string;
  readonly genesisId: string;
  readonly baseRateBps: number;
  readonly minFloorBps: number;
  readonly probationRateBps: number;
  readonly cleanRepGain: number;
  readonly divergenceRepSlash: number;
  readonly slashAuditBoostBps: number;
  readonly cleanBoostDecayBps: number;
  readonly demurrageBps: number;
  readonly graduationVerifiedJobs: number;
  constructor(config?: AdaptiveAuditConfig | null);
  registerFounder(peerId: string, day: number, initialRep: number): PeerAuditState;
  invitePeer(inviterId: string, inviteeId: string, day: number, stakeRep: number): PeerAuditState;
  getPeer(peerId: string): PeerAuditState | undefined;
  getBond(inviteeId: string): InviteBond | undefined;
  effectiveBondStake(inviteeId: string, currentDay: number): number;
  getResolvedJobCount(): number;
  computeAuditRateBps(peerId: string): number;
  isE1DispatchEligible(peerId: string): boolean;
  shouldAuditJob(jobId: string, workerId: string, epochEntropy: string): boolean;
  resolveAuditedJob(jobId: string, workerId: string, diverged: boolean, currentDay: number): AuditResolution;
  resolveAuditorSlash(jobId: string, auditorId: string): AuditResolution;
  applyDemurrage(liquidCents: number, escrowedCents: number): DemurrageResult;
  summary(): R4AuditSummary;
}

export declare function createDefaultR4AuditEngine(): AdaptiveAuditEngine;
