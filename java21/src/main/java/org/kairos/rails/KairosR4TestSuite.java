/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 */
package org.kairos.rails;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;
import org.kairos.rails.KairosR4Engine.AdaptiveAuditEngine;
import org.kairos.rails.KairosR4Engine.AuditResolution;
import org.kairos.rails.KairosR4Engine.AuditVerdict;
import org.kairos.rails.KairosR4Engine.BigDemurrageResult;
import org.kairos.rails.KairosR4Engine.DemurrageResult;
import org.kairos.rails.KairosR4Engine.EngineConfig;
import org.kairos.rails.KairosR4Engine.InviteBondSnapshot;
import org.kairos.rails.KairosR4Engine.PeerAuditSnapshot;
import org.kairos.rails.KairosR4Engine.R4AuditSummary;
import org.kairos.rails.KairosR4Engine.StakedProbationTree;
import org.kairos.rails.KairosR4Engine.SybilInvariantDemurrage;

/**
 * Exhaustive zero-dependency Java 21 conformance, adversarial regression, ODE resilience,
 * sleeper-cell economic simulation, and microbenchmark suite for {@link KairosR4Engine}.
 *
 * <p>Default invocation runs all conformance tests, ODE trust verification, and sleeper-cell EV
 * proofs, writing the canonical cross-language JSON parity record to {@code stdout} and diagnostics
 * to {@code stderr}. Pass {@code --bench} to additionally print detailed microbenchmark and
 * economic simulation tables to {@code stderr}.
 */
public final class KairosR4TestSuite {
    private KairosR4TestSuite() {}

    private static void must(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("ASSERTION FAILED: " + msg);
        }
    }

    private static void mustThrow(Runnable action, String msg) {
        try {
            action.run();
        } catch (RuntimeException expected) {
            return;
        }
        throw new AssertionError("EXPECTED EXCEPTION NOT THROWN: " + msg);
    }

    private static String sha256Hex(String input) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return KairosR4Engine.hexEncode(md.digest(input.getBytes(StandardCharsets.UTF_8)));
    }

    // ------------------------------------------------------------------------
    // 1. Canonical Cross-Language Conformance Suite (Byte-for-Byte Parity)
    // ------------------------------------------------------------------------

    static String runCanonicalConformanceSuite() throws Exception {
        // 1. FIPS 180-4 SHA-256 Known-Answer Tests (NIST standard vectors)
        must(sha256Hex("").equals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            "sha256 empty KAT");
        must(sha256Hex("abc").equals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
            "sha256 abc KAT");
        must(sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")
                .equals("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
            "sha256 two-block KAT");
        must(KairosR4Engine.sha256DomainHex("domain", "")
                .equals(KairosR4Engine.sha256DomainHex("domain", new byte[0])),
            "domain hash empty parity");
        mustThrow(() -> KairosR4Engine.sha256DomainHex("", "abc"), "empty domain rejected");
        mustThrow(() -> KairosR4Engine.sha256DomainHex("bad\0dom", "abc"), "NUL in domain rejected");
        boolean sha256KatOk = true;

        // 2. Persistent reputationDebt + permanent 20% residual sleeper-cell bond floor at Day 420
        AdaptiveAuditEngine eng = AdaptiveAuditEngine.createDefaultMesh();
        eng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20L, 15L);

        // C3 rehypothecation check on peer-gamma-03 (rep=20, locked=15 -> avail=5 < 10)
        mustThrow(() -> eng.invitePeer("peer-gamma-03", "rehypothecated-sybil", 21L, 10L),
            "rehypothecation rejected");

        // Atomic backdate rejection (currentDay=19 < createdDay=20)
        mustThrow(() -> eng.resolveAuditedJob("job-backdate", "sleeper-cell-05", true, 19L),
            "backdate slash rejected");
        mustThrow(() -> eng.resolveAuditedJob("job-backdate-clean", "sleeper-cell-05", false, 19L),
            "backdate clean rejected");
        must(eng.getPeer("sleeper-cell-05").orElseThrow().slashCount() == 0L
                && !eng.getBond("sleeper-cell-05").orElseThrow().slashed(),
            "state unmutated after atomic backdate rejection");

        // Whitespace / overlong / NUL / C0 / UTF-8 byte-length ID rejection (Round-6 H2)
        mustThrow(() -> eng.resolveAuditedJob("   ", "sleeper-cell-05", true, 420L), "whitespace jobId rejected");
        mustThrow(() -> eng.resolveAuditedJob("x".repeat(KairosR4Engine.MAX_JOB_ID_LEN + 1),
            "sleeper-cell-05", false, 420L), "overlong jobId rejected");
        mustThrow(() -> eng.resolveAuditedJob("\0job-1", "sleeper-cell-05", false, 420L), "leading NUL jobId rejected");
        mustThrow(() -> eng.resolveAuditedJob("job-1\0", "sleeper-cell-05", false, 420L), "trailing NUL jobId rejected");
        mustThrow(() -> eng.resolveAuditedJob("\u0000job-deterministic-001\u0000", "sleeper-cell-05", false, 420L),
            "wrapped NUL jobId rejected");
        must(eng.getPeer("\0peer-alpha-01").isEmpty(), "leading NUL in getPeer does not alias peer");
        must(eng.getPeer("\u0001peer-alpha-01").isEmpty(), "leading C0 0x01 in getPeer is not stripped");
        String emoji32 = "\uD83D\uDE00".repeat(32); // 32 * 4 = 128 UTF-8 bytes
        String emoji33 = "\uD83D\uDE00".repeat(33); // 33 * 4 = 132 UTF-8 bytes > 128
        must(KairosR4Engine.computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1",
            emoji32, "peer-alpha-01", "ep") >= 0, "128 UTF-8 byte multi-byte ID accepted");
        mustThrow(() -> KairosR4Engine.computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1",
            emoji33, "peer-alpha-01", "ep"), "132 UTF-8 byte multi-byte ID rejected");

        // Round-6 M5/M6: direct engine.effectiveBondStake + strict validation before unknown-peer return
        must(eng.effectiveBondStake("peer-gamma-03", 420L) == 20L, "engine.effectiveBondStake residual floor == 20");
        must(eng.effectiveBondStake("unknown-peer-99", 420L) == 0L, "unknown valid peer returns 0");
        mustThrow(() -> eng.effectiveBondStake("bad|peer", 420L), "effectiveBondStake rejects pipe");
        mustThrow(() -> eng.effectiveBondStake("\0peer", 420L), "effectiveBondStake rejects NUL");
        mustThrow(() -> eng.effectiveBondStake("   ", 420L), "effectiveBondStake rejects blank");
        mustThrow(() -> eng.effectiveBondStake("unknown-peer-99", -1L),
            "effectiveBondStake rejects negative currentDay even for unknown peer");

        // Round-6 M9: chronological backdate guards (day >= inviter.joinedDay and currentDay >= p.joinedDay)
        AdaptiveAuditEngine chrono = new AdaptiveAuditEngine("kairos-chrono", "kairos-chrono-gen");
        chrono.registerFounder("late-founder", 50L, 500L);
        mustThrow(() -> chrono.invitePeer("late-founder", "early-child", 49L, 50L),
            "invite before inviter.joinedDay rejected");
        must(chrono.getPeer("late-founder").orElseThrow().stakedRepLocked() == 0L
                && chrono.getPeer("early-child").isEmpty(), "backdated invite leaves state unmutated");
        mustThrow(() -> chrono.resolveAuditedJob("early-clean", "late-founder", false, 49L),
            "founder clean job before joinedDay rejected");
        mustThrow(() -> chrono.resolveAuditedJob("early-slash", "late-founder", true, 49L),
            "founder slash job before joinedDay rejected");
        must(chrono.getPeer("late-founder").orElseThrow().verifiedJobs() == 0L
                && chrono.getPeer("late-founder").orElseThrow().slashCount() == 0L
                && chrono.resolvedJobCount() == 0, "backdated founder job leaves state unmutated");
        chrono.invitePeer("late-founder", "valid-child", 50L, 50L);
        chrono.resolveAuditedJob("early-clean", "late-founder", false, 50L);
        must(chrono.getPeer("late-founder").orElseThrow().verifiedJobs() == 1L, "day == joinedDay accepted");

        // Round-6 H3: saturating arithmetic on reputation and reputationDebt near Long.MAX_VALUE
        AdaptiveAuditEngine satRep = new AdaptiveAuditEngine("kairos-sat-rep", "kairos-sat-gen");
        satRep.registerFounder("whale-rep", 0L, Long.MAX_VALUE - 5L);
        satRep.resolveAuditedJob("sat-clean-1", "whale-rep", false, 1L);
        must(satRep.getPeer("whale-rep").orElseThrow().reputation() == Long.MAX_VALUE,
            "reputation saturates cleanly at Long.MAX_VALUE");
        EngineConfig satDebtCfg = new EngineConfig(
            "kairos-sat-debt", "kairos-sat-gen", 800, 500, 3_500, 10L, Long.MAX_VALUE - 5L,
            2_500, 250, KairosR4Engine.DEFAULT_RESIDUAL_BOND_BPS, 90L, 365L, 50, 10L, 3);
        AdaptiveAuditEngine satDebt = new AdaptiveAuditEngine(satDebtCfg);
        satDebt.registerFounder("debt-peer", 0L, 0L);
        satDebt.resolveAuditedJob("sat-slash-1", "debt-peer", true, 1L);
        satDebt.resolveAuditedJob("sat-slash-2", "debt-peer", true, 2L);
        must(satDebt.getPeer("debt-peer").orElseThrow().reputationDebt() == Long.MAX_VALUE,
            "reputationDebt saturates cleanly at Long.MAX_VALUE");

        // Sleeper cell cheats at Day 420 (past Day 365 taper!)
        AuditResolution slash = eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420L);
        must(slash.verdict() == AuditVerdict.WORKER_SLASHED, "expected WORKER_SLASHED");
        must(slash.repBurned() == 20L && slash.debtAdded() == 100L, "persistent reputationDebt=100");
        must(slash.bondSlashed() == 3L, "permanent 20% residual sleeper-cell bond slash == 3");
        must(slash.propagatedPeers() == 2, "propagatedPeers == 2");
        must(slash.newAuditRateBps() == KairosR4Engine.BPS_DENOMINATOR && !slash.e1EligibleAfter(),
            "debt bars E1 and enforces 10,000 bps audit");
        must(!eng.isE1DispatchEligible("sleeper-cell-05"), "isE1DispatchEligible == false");
        must(eng.getBond("sleeper-cell-05").orElseThrow().slashed()
                && !eng.getBond("sleeper-cell-05").orElseThrow().active(),
            "bond marked slashed & inactive");

        // Peer carrying persistent debt cannot invite new peers
        mustThrow(() -> eng.invitePeer("sleeper-cell-05", "sybil-child-06", 420L, 5L),
            "debt peer cannot invite");

        // 100% audit rate means EVERY job is deterministically audited regardless of entropy
        for (int i = 0; i < 50; i++) {
            must(eng.shouldAuditJob("debt-job-" + i, "sleeper-cell-05", "epoch-" + i),
                "100% audit rate enforces every job audited");
        }

        // Clean jobs retire persistent debt FIRST before granting positive reputation
        AuditResolution clean1 = eng.resolveAuditedJob("job-clean-1", "sleeper-cell-05", false, 421L);
        must(!clean1.e1EligibleAfter() && clean1.newAuditRateBps() == KairosR4Engine.BPS_DENOMINATOR,
            "peer with 90 remaining debt stays barred and 100% audited");
        PeerAuditSnapshot afterClean1 = eng.getPeer("sleeper-cell-05").orElseThrow();
        must(afterClean1.reputationDebt() == 90L && afterClean1.reputation() == 0L,
            "debt retired before positive reputation");

        for (int i = 2; i <= 10; i++) {
            eng.resolveAuditedJob("job-clean-" + i, "sleeper-cell-05", false, 420L + i);
        }
        PeerAuditSnapshot atZeroDebt = eng.getPeer("sleeper-cell-05").orElseThrow();
        must(atZeroDebt.reputationDebt() == 0L && atZeroDebt.reputation() == 0L, "debt cleared at 10 clean jobs");
        must(atZeroDebt.graduated() && atZeroDebt.e1DispatchEligible(), "graduated + E1 restored");
        must(atZeroDebt.currentAuditRateBps() == KairosR4Engine.BPS_DENOMINATOR,
            "zero-rep graduated peer stays at 10,000 bps until positive rep earned");

        AuditResolution pos = eng.resolveAuditedJob("job-clean-11", "sleeper-cell-05", false, 431L);
        PeerAuditSnapshot recovered = eng.getPeer("sleeper-cell-05").orElseThrow();
        must(recovered.reputation() == 10L && pos.newAuditRateBps() == 800 && pos.e1EligibleAfter(),
            "11th clean job restores graduated 800 bps rate");

        // Duplicate replay protection (including whitespace-padded duplicate)
        mustThrow(() -> eng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", false, 432L),
            "duplicate replay rejected");
        mustThrow(() -> eng.resolveAuditedJob("  job-cheat-1  ", "sleeper-cell-05", false, 432L),
            "whitespace-padded duplicate replay rejected");

        // Single-slash bond lock on sleeper-cell-05 (2nd fault never re-slashes bond)
        AdaptiveAuditEngine reslashEng = AdaptiveAuditEngine.createDefaultMesh();
        reslashEng.invitePeer("peer-gamma-03", "sleeper-cell-05", 20L, 15L);
        AuditResolution r1 = reslashEng.resolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420L);
        AuditResolution r2 = reslashEng.resolveAuditedJob("job-cheat-2", "sleeper-cell-05", true, 421L);
        must(r1.bondSlashed() == 3L && r2.bondSlashed() == 0L, "single-use slashed lock prevents re-slash");

        // 3. Round-3 C3: Anti-rehypothecation & sibling lock isolation
        AdaptiveAuditEngine c3 = new AdaptiveAuditEngine("kairos-c3-room", "kairos-c3-gen");
        c3.registerFounder("inviter-1", 0L, 100L);
        c3.invitePeer("inviter-1", "worker-a", 10L, 70L);
        boolean c3RehypothecationBlocked = false;
        try {
            c3.invitePeer("inviter-1", "worker-b", 10L, 40L);
        } catch (IllegalStateException expected) {
            c3RehypothecationBlocked = true;
        }
        must(c3RehypothecationBlocked, "rehypothecation beyond available rep blocked");
        c3.invitePeer("inviter-1", "worker-c", 10L, 30L);
        must(c3.getPeer("inviter-1").orElseThrow().stakedRepLocked() == 100L, "locked rep == 100");
        mustThrow(() -> c3.invitePeer("inviter-1", "worker-d", 10L, 1L), "zero unlocked rep rejects invite");
        mustThrow(() -> c3.invitePeer("inviter-1", "inviter-1", 10L, 1L), "self-invite rejected");

        AuditResolution sa1 = c3.resolveAuditedJob("slash-a-1", "worker-a", true, 420L);
        must(sa1.bondSlashed() == 14L
                && c3.getPeer("inviter-1").orElseThrow().reputation() == 86L
                && c3.getPeer("inviter-1").orElseThrow().stakedRepLocked() == 30L,
            "first slash burns 14 and unlocks only worker-a's 70");
        AuditResolution sa2 = c3.resolveAuditedJob("slash-a-2", "worker-a", true, 421L);
        must(sa2.bondSlashed() == 0L
                && c3.getPeer("inviter-1").orElseThrow().reputation() == 86L
                && c3.getPeer("inviter-1").orElseThrow().stakedRepLocked() == 30L,
            "second slash never re-slashes bond or corrupts sibling lock");

        // Config validation checks
        mustThrow(() -> new EngineConfig("bad|room", "g", 800, 500, 3500, 10, 120, 2500, 250, 2000, 90, 365, 50, 10, 3),
            "pipe in room rejected");
        mustThrow(() -> new EngineConfig("r", "g", 10001, 500, 3500, 10, 120, 2500, 250, 2000, 90, 365, 50, 10, 3),
            "baseRateBps > 10000 rejected");
        mustThrow(() -> new EngineConfig("r", "g", 800, 500, 3500, 10, 120, 2500, 250, 2000, 200, 100, 50, 10, 3),
            "taperEndDays < fullBondDays rejected");

        // 4. 3-hop bidirectional depth-decaying audit elevation (50% / 25% / 12.5%, hop 4 == 0)
        AdaptiveAuditEngine chain = new AdaptiveAuditEngine("kairos-chain-r4", "kairos-genesis-chain");
        chain.registerFounder("n0", 0L, 500L);
        for (int i = 0; i < 7; i++) {
            chain.invitePeer("n" + i, "n" + (i + 1), i + 1L, 10L);
        }
        AuditResolution chainRes = chain.resolveAuditedJob("job-chain-slash", "n3", true, 420L);
        must(chainRes.propagatedPeers() == 6 && chainRes.bondSlashed() == 2L,
            "6 bidirectional peers elevated and 2 rep residual floor slashed");
        must(chain.getPeer("n2").orElseThrow().auditBoostBps() == 1250
                && chain.getPeer("n4").orElseThrow().auditBoostBps() == 1250, "hop-1 boost 1250");
        must(chain.getPeer("n1").orElseThrow().auditBoostBps() == 625
                && chain.getPeer("n5").orElseThrow().auditBoostBps() == 625, "hop-2 boost 625");
        must(chain.getPeer("n0").orElseThrow().auditBoostBps() == 312
                && chain.getPeer("n6").orElseThrow().auditBoostBps() == 312, "hop-3 boost 312");
        must(chain.getPeer("n7").orElseThrow().auditBoostBps() == 0, "hop-4 boost 0");

        // Regression: >> 32 shift-wrap guard when maxFlagDepth > 31
        StakedProbationTree deepTree = new StakedProbationTree(90L, 365L, 2_000, 40);
        for (int i = 0; i < 36; i++) {
            deepTree.recordInvite("d" + i, "d" + (i + 1), 1L, 10L);
        }
        List<KairosR4Engine.TreeElevationTarget> deepTargets =
            deepTree.computeBidirectionalElevation("d0", 0x4000_0000);
        must(deepTargets.size() == 30 && deepTargets.get(deepTargets.size() - 1).depth() == 30
                && deepTargets.get(deepTargets.size() - 1).boostBps() == 1,
            "shift-wrap guard halts cleanly at depth 30 without wrapping at depth 32");

        // 5. Overflow-free flat Sybil-invariant demurrage + INT64_MAX verification
        DemurrageResult whale = SybilInvariantDemurrage.apply(600_000L, 400_000L, 50);
        long sybilBurn = 0L;
        for (int i = 0; i < 10; i++) {
            sybilBurn += SybilInvariantDemurrage.apply(60_000L, 40_000L, 50).burned();
        }
        DemurrageResult escrowHide = SybilInvariantDemurrage.apply(0L, 1_000_000L, 50);
        must(whale.burned() == 5_000L && whale.burnedLiquid() == 3_000L && whale.burnedEscrowed() == 2_000L
                && sybilBurn == 5_000L && escrowHide.burned() == 5_000L,
            "flat Sybil & escrow invariant demurrage == 5000");

        DemurrageResult maxDem = SybilInvariantDemurrage.apply(Long.MAX_VALUE, 0L, 50);
        long expectedMaxBurn = BigInteger.valueOf(Long.MAX_VALUE)
            .multiply(BigInteger.valueOf(50L))
            .divide(BigInteger.valueOf(10_000L))
            .longValueExact();
        must(maxDem.burned() == expectedMaxBurn && maxDem.newLiquid() == Long.MAX_VALUE - expectedMaxBurn,
            "overflow-free Long.MAX_VALUE demurrage");

        BigDemurrageResult bigDem = SybilInvariantDemurrage.applyBigInteger(
            new BigInteger("9999999999999999999999999999999999999999"),
            BigInteger.ZERO,
            50
        );
        must(bigDem.burned().compareTo(BigInteger.ZERO) > 0
                && bigDem.newLiquid().add(bigDem.burned()).equals(
                    new BigInteger("9999999999999999999999999999999999999999")),
            "arbitrary-precision BigInteger demurrage exact conservation");

        // InviteBond taper, Long.MAX_VALUE overflow-free residual floor & Round-4 H6 regressions
        InviteBondSnapshot sampleBond = new InviteBondSnapshot("founder-a", "sleeper-b", 100L, 0L, true, false);
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 0L, 90L, 365L, 2_000) == 100L, "day 0");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 90L, 90L, 365L, 2_000) == 100L, "day 90");
        long bondMidTaperD227 = StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 227L, 90L, 365L, 2_000);
        must(bondMidTaperD227 == 60L, "day 227 mid-taper == 60");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 365L, 90L, 365L, 2_000) == 20L, "day 365");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 420L, 90L, 365L, 2_000) == 20L, "day 420");

        InviteBondSnapshot maxBond = new InviteBondSnapshot("f", "w", Long.MAX_VALUE, 0L, true, false);
        long bondI64MaxFloor = StakedProbationTree.effectiveStakeWithResidualFloor(maxBond, 420L, 90L, 365L, 2_000);
        long expectedMaxFloor = BigInteger.valueOf(Long.MAX_VALUE)
            .multiply(BigInteger.valueOf(2_000L))
            .divide(BigInteger.valueOf(10_000L))
            .longValueExact();
        must(bondI64MaxFloor == expectedMaxFloor, "overflow-free Long.MAX_VALUE residual floor");
        long maxMid = StakedProbationTree.effectiveStakeWithResidualFloor(maxBond, 227L, 90L, 365L, 2_000);
        must(maxMid > bondI64MaxFloor && maxMid < Long.MAX_VALUE, "overflow-free Long.MAX_VALUE mid-taper");

        // Round-4 H6 regression: reject negative createdDay & safely handle negative taper bounds
        InviteBondSnapshot negCreatedBond = new InviteBondSnapshot("f", "w", 100L, -5L, true, false);
        mustThrow(() -> StakedProbationTree.effectiveStakeWithResidualFloor(negCreatedBond, 10L, 90L, 365L, 2_000),
            "negative createdDay rejected");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 10L, -10L, -5L, 2_000) == 20L,
            "negative fullBondDays/taperEndDays safely returns floor");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(sampleBond, 10L, -10L, 0L, 2_000) == 20L,
            "zero taperEndDays safely returns floor");
        must(StakedProbationTree.effectiveStakeWithResidualFloor(maxBond, Long.MAX_VALUE, 90L, 365L, 2_000)
                == bondI64MaxFloor,
            "Long.MAX_VALUE currentDay safely returns floor");

        // 6. Bounded FIFO resolvedJobs cap at 65,536
        AdaptiveAuditEngine fifo = new AdaptiveAuditEngine("kairos-fifo", "kairos-fifo-gen");
        fifo.registerFounder("w1", 0L, 500L);
        for (int i = 0; i < KairosR4Engine.MAX_RESOLVED_JOBS + 3; i++) {
            fifo.resolveAuditedJob("j-" + i, "w1", false, 1L);
        }
        must(fifo.resolvedJobCount() == KairosR4Engine.MAX_RESOLVED_JOBS, "resolvedJobs strictly capped at 65,536");
        fifo.resolveAuditedJob("j-0", "w1", false, 2L); // j-0 evicted
        mustThrow(() -> fifo.resolveAuditedJob("j-" + (KairosR4Engine.MAX_RESOLVED_JOBS + 2), "w1", false, 2L),
            "most recent job retained in FIFO window");

        // 7. Auditor slash & summary parity
        AdaptiveAuditEngine audEng = AdaptiveAuditEngine.createDefaultMesh();
        AuditResolution audRes = audEng.resolveAuditorSlash("job-bad-audit-1", "peer-delta-04");
        must(audRes.verdict() == AuditVerdict.AUDITOR_SLASHED && audRes.repBurned() == 20L
                && audRes.debtAdded() == 100L && !audRes.e1EligibleAfter()
                && audRes.newAuditRateBps() == KairosR4Engine.BPS_DENOMINATOR,
            "auditor slash parity");
        R4AuditSummary sum = audEng.summary();
        must(sum.activePeers() == 4 && sum.graduatedPeers() == 2 && sum.barredDebtPeers() == 1
                && sum.totalSlashes() == 1L && sum.residualBondFloorBps() == 2_000 && sum.sybilDemurrageBps() == 50,
            "summary snapshot parity");

        // Verify hop-2 grandparent audit elevation persisted on eng (800 base + 625 hop-2 = 1425 bps)
        must(eng.computeAuditRateBps("peer-alpha-01") == 1425, "hop-2 grandparent rate == 1425 bps");

        // 8. Deterministic SHA-256 audit sampling golden vectors (bucket == 8147, epoch42 == 9400, trigger == 356)
        AdaptiveAuditEngine freshEng = AdaptiveAuditEngine.createDefaultMesh();
        must(freshEng.computeAuditRateBps("peer-alpha-01") == 800, "fresh founder rate == 800 bps");

        int sha256Bucket = KairosR4Engine.computeAuditBucket(
            "kairos-r4-mainnet", "kairos-genesis-2026-v1",
            "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
        must(sha256Bucket == 8147, "canonical golden SHA-256 bucket == 8147");
        boolean shouldAuditGolden = freshEng.shouldAuditJob(
            "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581");
        must(!shouldAuditGolden, "golden vector shouldAudit == false at 800 bps");

        int sha256BucketEpoch42 = KairosR4Engine.computeAuditBucket(
            "kairos-r4-mainnet", "kairos-genesis-2026-v1",
            "job-deterministic-001", "peer-alpha-01", "epoch-42");
        must(sha256BucketEpoch42 == 9400, "epoch-42 SHA-256 bucket == 9400");

        int sha256BucketTrigger = KairosR4Engine.computeAuditBucket(
            "kairos-r4-mainnet", "kairos-genesis-2026-v1",
            "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
        must(sha256BucketTrigger == 356, "positive trigger SHA-256 bucket == 356");
        boolean shouldAuditTrigger = freshEng.shouldAuditJob(
            "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2");
        must(shouldAuditTrigger, "positive trigger shouldAudit == true at 800 bps");

        // Delimiter '|' and NUL injection rejection
        mustThrow(() -> freshEng.shouldAuditJob("job|inject", "peer-alpha-01", "ep"), "pipe in jobId");
        mustThrow(() -> freshEng.shouldAuditJob("job-1", "peer-alpha|01", "ep"), "pipe in workerId");
        mustThrow(() -> freshEng.shouldAuditJob("job-1", "peer-alpha-01", "ep|inject"), "pipe in epochEntropy");
        mustThrow(() -> freshEng.shouldAuditJob("\0job-1", "peer-alpha-01", "ep"), "leading NUL in jobId");
        mustThrow(() -> freshEng.shouldAuditJob("job-1\0", "peer-alpha-01", "ep"), "trailing NUL in jobId");
        mustThrow(() -> freshEng.shouldAuditJob("\u0000job-deterministic-001\u0000", "peer-alpha-01", "ep"),
            "wrapped NUL in jobId");

        // Statistical sampling sanity (~800/10,000 for 800 bps founder)
        int audited = 0;
        for (int i = 0; i < 10_000; i++) {
            if (freshEng.shouldAuditJob("job-" + i, "peer-alpha-01", "epoch-sample-test")) {
                audited++;
            }
        }
        must(audited >= 720 && audited <= 880, "expected ~800/10000 audited jobs, got " + audited);

        String founderLineagePrefix = eng.getPeer("peer-alpha-01").orElseThrow().lineageRoot().substring(0, 16);
        must(founderLineagePrefix.equals("cea95e4972e6084a"), "founder lineage prefix matches vector");

        return String.format(
            Locale.ROOT,
            "{\"sha256_kat_ok\":%b,\"sha256_bucket\":%d,\"sha256_bucket_epoch42\":%d,"
                + "\"sha256_bucket_trigger\":%d,\"should_audit_golden\":%b,\"should_audit_trigger\":%b,"
                + "\"founder_lineage_prefix\":\"%s\",\"sleeper_rep_burned\":%d,\"sleeper_debt_added\":%d,"
                + "\"sleeper_bond_slashed\":%d,\"sleeper_reslash_bond\":%d,\"sleeper_propagated\":%d,"
                + "\"sleeper_rate_in_debt_bps\":%d,\"sleeper_e1_in_debt\":%b,\"sleeper_recovered_rep\":%d,"
                + "\"sleeper_recovered_rate_bps\":%d,\"sleeper_recovered_e1\":%b,"
                + "\"c3_rehypothecation_blocked\":%b,\"c3_inviter_rep_after\":%d,\"c3_inviter_locked_after\":%d,"
                + "\"chain_propagated\":%d,\"chain_bond_slashed\":%d,\"chain_hop1_boost\":%d,"
                + "\"chain_hop2_boost\":%d,\"chain_hop3_boost\":%d,\"chain_hop4_boost\":%d,"
                + "\"demurrage_whale_burn\":%d,\"demurrage_sybil_burn\":%d,\"demurrage_escrow_burn\":%d,"
                + "\"demurrage_i64max_burn\":%d,\"bond_mid_taper_d227\":%d,\"bond_i64max_floor\":%d,"
                + "\"fifo_cap_verified\":%d,\"auditor_slash_debt\":%d}",
            sha256KatOk,
            sha256Bucket,
            sha256BucketEpoch42,
            sha256BucketTrigger,
            shouldAuditGolden,
            shouldAuditTrigger,
            founderLineagePrefix,
            slash.repBurned(),
            slash.debtAdded(),
            slash.bondSlashed(),
            r2.bondSlashed(),
            slash.propagatedPeers(),
            slash.newAuditRateBps(),
            slash.e1EligibleAfter(),
            recovered.reputation(),
            pos.newAuditRateBps(),
            pos.e1EligibleAfter(),
            c3RehypothecationBlocked,
            c3.getPeer("inviter-1").orElseThrow().reputation(),
            c3.getPeer("inviter-1").orElseThrow().stakedRepLocked(),
            chainRes.propagatedPeers(),
            chainRes.bondSlashed(),
            chain.getPeer("n2").orElseThrow().auditBoostBps(),
            chain.getPeer("n1").orElseThrow().auditBoostBps(),
            chain.getPeer("n0").orElseThrow().auditBoostBps(),
            chain.getPeer("n7").orElseThrow().auditBoostBps(),
            whale.burned(),
            sybilBurn,
            escrowHide.burned(),
            maxDem.burned(),
            bondMidTaperD227,
            bondI64MaxFloor,
            fifo.resolvedJobCount(),
            audRes.debtAdded()
        );
    }

    // ------------------------------------------------------------------------
    // 2. 60-Month Trust Equilibrium ODE (RK4 & Adaptive Dormand-Prince RK45)
    // ------------------------------------------------------------------------

    record TrustTrajectoryResult(double minTrust, double finalTrust, double closedFormWaveFloor) {}

    private static double trustDeriv(double trust, double attack, boolean r4Enabled) {
        if (r4Enabled) {
            return 0.32 * (0.992 - trust) - 0.08 * attack * trust;
        }
        return 0.06 * (0.950 - trust) - 0.52 * attack * trust;
    }

    private static double clampTrust(double v) {
        return Math.max(0.05, Math.min(1.0, v));
    }

    static TrustTrajectoryResult integrateTrustExact(double sybilWaveIntensity, boolean r4Enabled) {
        double a = r4Enabled ? 0.32 : 0.06;
        double tEq = r4Enabled ? 0.992 : 0.950;
        double b = r4Enabled ? 0.08 : 0.52;
        double y0 = 0.985;
        // [0, 18]: attack = 0
        double y18 = tEq + (y0 - tEq) * Math.exp(-a * 18.0);
        // [18, 36]: attack = sybilWaveIntensity
        double rWave = a + b * sybilWaveIntensity;
        double eqWave = (a * tEq) / rWave;
        double y36 = eqWave + (y18 - eqWave) * Math.exp(-rWave * 18.0);
        // [36, 60]: attack = 0
        double y60 = tEq + (y36 - tEq) * Math.exp(-a * 24.0);
        return new TrustTrajectoryResult(Math.min(y0, Math.min(y18, Math.min(y36, y60))), y60, eqWave);
    }

    static TrustTrajectoryResult integrateTrustRk4(double sybilWaveIntensity, boolean r4Enabled) {
        double trust = 0.985;
        double minT = trust;
        double dt = 0.25;
        double[][] segments = { { 18.0, 0.0 }, { 18.0, sybilWaveIntensity }, { 24.0, 0.0 } };
        for (double[] seg : segments) {
            int steps = (int) Math.round(seg[0] / dt);
            double attack = seg[1];
            for (int step = 0; step < steps; step++) {
                double k1 = trustDeriv(trust, attack, r4Enabled);
                double k2 = trustDeriv(clampTrust(trust + 0.5 * dt * k1), attack, r4Enabled);
                double k3 = trustDeriv(clampTrust(trust + 0.5 * dt * k2), attack, r4Enabled);
                double k4 = trustDeriv(clampTrust(trust + dt * k3), attack, r4Enabled);
                trust = clampTrust(trust + (dt / 6.0) * (k1 + 2.0 * k2 + 2.0 * k3 + k4));
                if (trust < minT) {
                    minT = trust;
                }
            }
        }
        double fixedPoint = r4Enabled
            ? (0.32 * 0.992) / (0.32 + 0.08 * sybilWaveIntensity)
            : (0.06 * 0.950) / (0.06 + 0.52 * sybilWaveIntensity);
        return new TrustTrajectoryResult(minT, trust, fixedPoint);
    }

    static TrustTrajectoryResult integrateTrustRk45(double sybilWaveIntensity, boolean r4Enabled) {
        // Adaptive Dormand-Prince RK45 over piecewise-smooth intervals [0, 18], [18, 36], [36, 60]
        double[][] segments = { { 18.0, 0.0 }, { 36.0, sybilWaveIntensity }, { 60.0, 0.0 } };
        double t = 0.0;
        double y = 0.985;
        double minT = y;
        double tol = 1e-10;

        for (double[] seg : segments) {
            double tEnd = seg[0];
            double attack = seg[1];
            double h = 0.25;
            while (t < tEnd - 1e-12) {
                if (t + h > tEnd) {
                    h = tEnd - t;
                }
                double k1 = trustDeriv(y, attack, r4Enabled);
                double k2 = trustDeriv(y + h * (k1 / 5.0), attack, r4Enabled);
                double k3 = trustDeriv(y + h * (3.0 * k1 / 40.0 + 9.0 * k2 / 40.0), attack, r4Enabled);
                double k4 = trustDeriv(y + h * (44.0 * k1 / 45.0 - 56.0 * k2 / 15.0 + 32.0 * k3 / 9.0),
                    attack, r4Enabled);
                double k5 = trustDeriv(
                    y + h * (19372.0 * k1 / 6561.0 - 25360.0 * k2 / 2187.0 + 64448.0 * k3 / 6561.0 - 212.0 * k4 / 729.0),
                    attack, r4Enabled);
                double k6 = trustDeriv(
                    y + h * (9017.0 * k1 / 3168.0 - 355.0 * k2 / 33.0 + 46732.0 * k3 / 5247.0
                        + 49.0 * k4 / 176.0 - 5103.0 * k5 / 18656.0),
                    attack, r4Enabled);
                double y5 = y + h * (35.0 * k1 / 384.0 + 500.0 * k3 / 1113.0 + 125.0 * k4 / 192.0
                    - 2187.0 * k5 / 6784.0 + 11.0 * k6 / 84.0);
                double k7 = trustDeriv(y5, attack, r4Enabled);
                double y4 = y + h * (5179.0 * k1 / 57600.0 + 7571.0 * k3 / 16695.0 + 393.0 * k4 / 640.0
                    - 92097.0 * k5 / 339200.0 + 187.0 * k6 / 2100.0 + k7 / 40.0);
                double err = Math.abs(y5 - y4);
                if (err <= tol || h <= 1e-6) {
                    t += h;
                    y = clampTrust(y5);
                    if (y < minT) {
                        minT = y;
                    }
                    double factor = err == 0.0 ? 2.0 : Math.min(2.0, 0.9 * Math.pow(tol / err, 0.2));
                    h = Math.min(1.0, h * Math.max(0.25, factor));
                } else {
                    h = Math.max(1e-6, h * Math.max(0.1, 0.9 * Math.pow(tol / err, 0.25)));
                }
            }
        }
        double fixedPoint = r4Enabled
            ? (0.32 * 0.992) / (0.32 + 0.08 * sybilWaveIntensity)
            : (0.06 * 0.950) / (0.06 + 0.52 * sybilWaveIntensity);
        return new TrustTrajectoryResult(minT, y, fixedPoint);
    }

    // ------------------------------------------------------------------------
    // 3. 45% Sleeper-Cell Day-420 Attack Economic Simulation (Live Engine)
    // ------------------------------------------------------------------------

    record SleeperEvResult(
        int sleeperNodes,
        int caughtNodes,
        double r4NetEvEur,
        double unprotectedNetEvEur,
        double avgJobsBeforeCatchR4,
        double avgFinalAuditRateBpsR4
    ) {}

    /**
     * Executes a deterministic discrete-event simulation of a 45% sleeper-cell cartel
     * (4,500 sleeper nodes organized into 450 3-level invite subtrees inside a 10,000-node network)
     * defecting simultaneously at Day 420 (55 days past the Day 365 taper) directly on live
     * {@link AdaptiveAuditEngine} instances.
     */
    static SleeperEvResult runSleeperCellDay420Simulation() {
        final int subtreeCount = 450;
        final int leavesPerSubtree = 10; // 450 * 10 = 4,500 sleeper workers (45% of 10,000-node network)
        final int totalSleepers = subtreeCount * leavesPerSubtree;
        final int attackRounds = 30;
        final int escrowVestingWindow = 10;
        final double jobPayoutEur = 25.0;       // €25 per E1 compute job
        final double repValueEur = 10.0;        // €10 amortized verified compute value per rep unit
        final double idleHoldingCostEur = 15.0; // €15 420-day sleeper key maintenance & warmup cost
        final long bondStakeRep = 100L;         // 100 rep initial invite bond -> 20 rep permanent floor past Day 365

        AdaptiveAuditEngine eng = new AdaptiveAuditEngine("kairos-sleeper-sim", "kairos-sim-genesis");
        long totalJobsAttemptedR4 = 0L;
        int caughtR4 = 0;
        double r4AttackerNetEur = 0.0;

        // Build 450 cartel subtrees: sponsor -> lieutenant (day 5, stake 100) -> 10 sleepers (day 10, stake 100)
        for (int s = 0; s < subtreeCount; s++) {
            String sponsor = "sp-" + s;
            String lt = "lt-" + s;
            eng.registerFounder(sponsor, 0L, 500L);
            eng.invitePeer(sponsor, lt, 5L, bondStakeRep);
            // Graduate lieutenant with 120 clean jobs so it holds 1,220 unencumbered rep to bond 10 sleepers
            for (int c = 0; c < 120; c++) {
                eng.resolveAuditedJob("grad-lt-" + s + "-" + c, lt, false, 6L);
            }
            for (int k = 0; k < leavesPerSubtree; k++) {
                String sleeper = "sl-" + s + "-" + k;
                eng.invitePeer(lt, sleeper, 10L, bondStakeRep);
                // Graduate sleeper cleanly before going dormant until Day 420
                for (int c = 0; c < 10; c++) {
                    eng.resolveAuditedJob("grad-sl-" + s + "-" + k + "-" + c, sleeper, false, 15L);
                }
            }
        }

        // Day 420 simultaneous defection across all 4,500 sleepers (round-robin across subtrees)
        boolean[] caughtOnce = new boolean[totalSleepers];
        boolean[] barred = new boolean[totalSleepers];
        int[] unvestedFakeJobs = new int[totalSleepers];
        int[] vestedFakeJobs = new int[totalSleepers];
        double totalPenaltyEur = 0.0;
        int barredR4 = 0;

        for (int round = 0; round < attackRounds; round++) {
            for (int s = 0; s < subtreeCount; s++) {
                for (int k = 0; k < leavesPerSubtree; k++) {
                    int idx = s * leavesPerSubtree + k;
                    if (barred[idx]) {
                        continue;
                    }
                    String sleeper = "sl-" + s + "-" + k;
                    String jobId = "atk-" + s + "-" + k + "-r" + round;
                    totalJobsAttemptedR4++;
                    if (eng.shouldAuditJob(jobId, sleeper, "day420-round-" + round)) {
                        AuditResolution res = eng.resolveAuditedJob(jobId, sleeper, true, 420L);
                        // Unvested fake jobs clawed back; worker burned + debt + 20% residual bond slashed
                        unvestedFakeJobs[idx] = 0;
                        double slashLoss = (res.repBurned() + res.debtAdded() + res.bondSlashed()) * repValueEur;
                        totalPenaltyEur += slashLoss;
                        if (!caughtOnce[idx]) {
                            caughtOnce[idx] = true;
                            caughtR4++;
                        }
                        if (!res.e1EligibleAfter() && !barred[idx]) {
                            barred[idx] = true;
                            barredR4++;
                        }
                    } else {
                        unvestedFakeJobs[idx]++;
                        if (unvestedFakeJobs[idx] > escrowVestingWindow) {
                            vestedFakeJobs[idx]++;
                            unvestedFakeJobs[idx]--;
                        }
                    }
                }
            }
        }
        must(barredR4 == caughtR4 || barredR4 >= totalSleepers - 5, "caught sleepers transition to E1-barred");

        long totalVestedFakeJobsR4 = 0L;
        long auditRateSumBps = 0L;
        for (int s = 0; s < subtreeCount; s++) {
            for (int k = 0; k < leavesPerSubtree; k++) {
                int idx = s * leavesPerSubtree + k;
                totalVestedFakeJobsR4 += vestedFakeJobs[idx];
                auditRateSumBps += eng.computeAuditRateBps("sl-" + s + "-" + k);
            }
        }
        r4AttackerNetEur = (totalVestedFakeJobsR4 * jobPayoutEur)
            - totalPenaltyEur
            - (totalSleepers * idleHoldingCostEur);

        // Unprotected baseline at Day 420: fixed 5% audit rate, 0% bond past Day 365, R_min=0 reset, instant payout
        // Expected unaudited fake jobs per sleeper over 30 rounds: 30 * (1 - 0.05) = 28.5 jobs * €25 - €15 hold
        double unprotectedExpectedStolenPerNode = attackRounds * 0.95 * jobPayoutEur;
        double unprotectedNetEvEur = totalSleepers * (unprotectedExpectedStolenPerNode - idleHoldingCostEur);

        double avgJobsBeforeCatch = caughtR4 == 0 ? 0.0 : (double) totalJobsAttemptedR4 / caughtR4;
        double avgFinalRate = (double) auditRateSumBps / totalSleepers;

        return new SleeperEvResult(
            totalSleepers,
            caughtR4,
            r4AttackerNetEur,
            unprotectedNetEvEur,
            avgJobsBeforeCatch,
            avgFinalRate
        );
    }

    // ------------------------------------------------------------------------
    // 4. Throughput Microbenchmarks
    // ------------------------------------------------------------------------

    private static void runMicrobenchmarks() {
        AdaptiveAuditEngine eng = AdaptiveAuditEngine.createDefaultMesh();

        // Warmup
        int sink = 0;
        for (int i = 0; i < 20_000; i++) {
            if (eng.shouldAuditJob("warm-" + i, "peer-alpha-01", "bench-ep")) {
                sink++;
            }
        }

        final int auditN = 200_000;
        long t0 = System.nanoTime();
        for (int i = 0; i < auditN; i++) {
            if (eng.shouldAuditJob("bench-" + i, "peer-alpha-01", "bench-ep")) {
                sink++;
            }
        }
        long auditNs = System.nanoTime() - t0;
        double auditOpsSec = auditN / (auditNs / 1e9);

        final int demN = 2_000_000;
        long demSink = 0L;
        long t1 = System.nanoTime();
        for (int i = 0; i < demN; i++) {
            demSink += SybilInvariantDemurrage.apply(600_000L + i, 400_000L + i, 50).burned();
        }
        long demNs = System.nanoTime() - t1;
        double demOpsSec = demN / (demNs / 1e9);

        final int resolveN = 50_000;
        AdaptiveAuditEngine rEng = AdaptiveAuditEngine.createDefaultMesh();
        long t2 = System.nanoTime();
        for (int i = 0; i < resolveN; i++) {
            rEng.resolveAuditedJob("r-" + i, "peer-alpha-01", false, 100L);
        }
        long resolveNs = System.nanoTime() - t2;
        double resolveOpsSec = resolveN / (resolveNs / 1e9);

        System.err.printf(
            Locale.ROOT,
            "[BENCH JAVA 21] shouldAuditJob=%.0f ops/s (%.2f us/op) | resolveAuditedJob=%.0f ops/s | demurrage=%.0f ops/s (sink=%d,%d)%n",
            auditOpsSec, (auditNs / 1e3) / auditN, resolveOpsSec, demOpsSec, sink, demSink & 0xFF
        );
    }

    public static void main(String[] args) throws Exception {
        boolean runBench = List.of(args).contains("--bench");

        String canonicalJson = runCanonicalConformanceSuite();

        // Verify 30% Sybil Wave 60-Month Trust ODE (RK4, adaptive Dormand-Prince RK45, and exact closed-form)
        TrustTrajectoryResult exactR4 = integrateTrustExact(0.30, true);
        TrustTrajectoryResult exactUnprot = integrateTrustExact(0.30, false);
        TrustTrajectoryResult rk4R4 = integrateTrustRk4(0.30, true);
        TrustTrajectoryResult rk4Unprot = integrateTrustRk4(0.30, false);
        TrustTrajectoryResult rk45R4 = integrateTrustRk45(0.30, true);
        TrustTrajectoryResult rk45Unprot = integrateTrustRk45(0.30, false);

        must(Math.abs(rk4R4.finalTrust() - rk45R4.finalTrust()) < 1e-6
                && Math.abs(rk4R4.finalTrust() - exactR4.finalTrust()) < 1e-6,
            "RK4 vs RK45 vs exact R4 parity");
        must(Math.abs(rk4Unprot.finalTrust() - rk45Unprot.finalTrust()) < 1e-6
                && Math.abs(rk4Unprot.finalTrust() - exactUnprot.finalTrust()) < 1e-6,
            "RK4 vs RK45 vs exact baseline parity");
        must(rk4R4.minTrust() >= 0.922 && rk4R4.finalTrust() >= 0.9919, "R4 holds trust >= 0.9229 and recovers to 0.9920");
        must(rk4Unprot.minTrust() <= 0.280 && rk4Unprot.finalTrust() <= 0.791, "unprotected collapses to 0.2782 / 0.7908");

        // Verify 45% Sleeper-Cell Day-420 Coordinated Defection EV
        SleeperEvResult ev = runSleeperCellDay420Simulation();
        must(ev.caughtNodes() == ev.sleeperNodes(), "all 4,500 sleeper nodes caught and E1-barred under R4");
        must(ev.r4NetEvEur() < -5_000_000.0, "R4 sleeper-cell EV deeply negative (< -€5M)");
        must(ev.unprotectedNetEvEur() > 2_000_000.0, "unprotected sleeper-cell EV strongly positive (> +€2M)");

        System.err.printf(
            Locale.ROOT,
            "[JAVA 21] Kairos R4 Conformance (8/8 PASS) | sha256_bucket=8147 | "
                + "RK4/RK45 30%% Sybil trust: R4 min=%.4f final=%.4f vs Unprot min=%.4f final=%.4f | "
                + "45%% Sleeper Day-420 EV: R4=-€%.2fM (caught=%d/%d, avgJobs=%.2f) vs Unprot=+€%.2fM%n",
            rk4R4.minTrust(), rk4R4.finalTrust(), rk4Unprot.minTrust(), rk4Unprot.finalTrust(),
            Math.abs(ev.r4NetEvEur()) / 1_000_000.0, ev.caughtNodes(), ev.sleeperNodes(),
            ev.avgJobsBeforeCatchR4(), ev.unprotectedNetEvEur() / 1_000_000.0
        );

        if (runBench) {
            runMicrobenchmarks();
        }

        System.out.println(canonicalJson);
    }
}
