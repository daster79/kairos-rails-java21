/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 */
package org.kairos.rails;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Kairos Rails R4 — Zero-Dependency Java 21 Economic Security Reference Implementation.
 *
 * <p>Provides deterministic, cross-language bit-for-bit compatible implementations of:
 * <ul>
 *   <li>{@link AdaptiveAuditEngine} — persistent {@code reputationDebt} (no {@code R_min = 0}
 *       reset, E1 dispatch ban + {@code 10,000 bps} mandatory auditing until retired),
 *       anti-rehypothecation stake locking, deterministic SHA-256 audit sampling with {@code |}
 *       delimiter injection protection, and bounded FIFO replay protection ({@code 65,536} jobs).</li>
 *   <li>{@link StakedProbationTree} — permanent {@code 20%} ({@code 2,000 bps}) residual
 *       sleeper-cell invite bond floor past Day 365, single-slash bond lock, atomic backdate
 *       rejection, overflow-free 64-bit / {@link BigInteger} taper arithmetic, and 3-hop
 *       bidirectional depth-decaying collusion audit elevation ({@code 50% / 25% / 12.5%}).</li>
 *   <li>{@link SybilInvariantDemurrage} — overflow-free flat demurrage applied symmetrically over
 *       {@code (liquid + escrowed)} balances so account splitting and escrow hiding yield
 *       {@code 0.00%} systematic evasion.</li>
 * </ul>
 */
public final class KairosR4Engine {
    /** 100.00% expressed in basis points. */
    public static final int BPS_DENOMINATOR = 10_000;

    /** Permanent 20% ({@code 2,000 bps}) residual invite bond floor past Day 365. */
    public static final int DEFAULT_RESIDUAL_BOND_BPS = 2_000;

    /** Bidirectional collusion audit elevation hop limit (ancestors and descendants). */
    public static final int MAX_TREE_FLAG_DEPTH = 3;

    /** Bounded FIFO capacity for resolved job replay protection. */
    public static final int MAX_RESOLVED_JOBS = 65_536;

    /** Maximum number of registered peers in a single in-memory engine instance. */
    public static final int MAX_PEERS = 65_536;

    /** Maximum trimmed identifier length in UTF-8 bytes. */
    public static final int MAX_JOB_ID_LEN = 128;

    private static final BigInteger BIG_BPS_DENOM = BigInteger.valueOf(BPS_DENOMINATOR);

    private KairosR4Engine() {}

    /** Outcome verdict of an audited job settlement. */
    public enum AuditVerdict {
        CLEAN,
        WORKER_SLASHED,
        AUDITOR_SLASHED
    }

    /** Immutable configuration for {@link AdaptiveAuditEngine}. */
    public record EngineConfig(
        String room,
        String genesisId,
        int baseRateBps,
        int minFloorBps,
        int probationRateBps,
        long cleanRepGain,
        long divergenceRepSlash,
        int slashAuditBoostBps,
        int cleanBoostDecayBps,
        int residualBondBps,
        long fullBondDays,
        long taperEndDays,
        int demurrageBps,
        long graduationVerifiedJobs,
        int maxTreeFlagDepth
    ) {
        public EngineConfig {
            room = requireCleanId(room, "room");
            genesisId = requireCleanId(genesisId, "genesisId");
            requirePositiveBps(baseRateBps, "baseRateBps");
            requirePositiveBps(minFloorBps, "minFloorBps");
            requirePositiveBps(probationRateBps, "probationRateBps");
            requirePositiveLong(cleanRepGain, "cleanRepGain");
            requirePositiveLong(divergenceRepSlash, "divergenceRepSlash");
            requirePositiveBps(slashAuditBoostBps, "slashAuditBoostBps");
            requirePositiveBps(cleanBoostDecayBps, "cleanBoostDecayBps");
            requirePositiveBps(residualBondBps, "residualBondBps");
            requirePositiveLong(fullBondDays, "fullBondDays");
            requirePositiveLong(taperEndDays, "taperEndDays");
            if (taperEndDays < fullBondDays) {
                throw new IllegalArgumentException("kairos r4: taperEndDays must be >= fullBondDays");
            }
            requirePositiveBps(demurrageBps, "demurrageBps");
            requirePositiveLong(graduationVerifiedJobs, "graduationVerifiedJobs");
            if (maxTreeFlagDepth <= 0) {
                throw new IllegalArgumentException("kairos r4: maxTreeFlagDepth must be positive");
            }
        }

        public static EngineConfig defaults() {
            return new EngineConfig(
                "kairos-r4-mainnet",
                "kairos-genesis-2026-v1",
                800,
                500,
                3_500,
                10L,
                120L,
                2_500,
                250,
                DEFAULT_RESIDUAL_BOND_BPS,
                90L,
                365L,
                50,
                10L,
                MAX_TREE_FLAG_DEPTH
            );
        }

        public static EngineConfig forRoom(String room, String genesisId) {
            EngineConfig d = defaults();
            return new EngineConfig(
                room,
                genesisId,
                d.baseRateBps,
                d.minFloorBps,
                d.probationRateBps,
                d.cleanRepGain,
                d.divergenceRepSlash,
                d.slashAuditBoostBps,
                d.cleanBoostDecayBps,
                d.residualBondBps,
                d.fullBondDays,
                d.taperEndDays,
                d.demurrageBps,
                d.graduationVerifiedJobs,
                d.maxTreeFlagDepth
            );
        }
    }

    /** Immutable snapshot of a peer's economic and audit security state. */
    public record PeerAuditSnapshot(
        String peerId,
        String invitedBy,
        String lineageRoot,
        long joinedDay,
        long reputation,
        long reputationDebt,
        long stakedRepLocked,
        boolean graduated,
        long consecutiveCleanAudits,
        long verifiedJobs,
        long slashCount,
        int auditBoostBps,
        int currentAuditRateBps,
        boolean e1DispatchEligible
    ) {}

    /** Immutable snapshot of an invite bond. */
    public record InviteBondSnapshot(
        String inviter,
        String invitee,
        long stakedReputation,
        long createdDay,
        boolean active,
        boolean slashed
    ) {}

    /** Result of resolving a single audited compute job. */
    public record AuditResolution(
        String jobId,
        String workerId,
        AuditVerdict verdict,
        long repBurned,
        long debtAdded,
        long bondSlashed,
        int propagatedPeers,
        int newAuditRateBps,
        boolean e1EligibleAfter
    ) {}

    /** Result of applying flat Sybil-invariant demurrage to 64-bit integer balances. */
    public record DemurrageResult(
        long newLiquid,
        long newEscrowed,
        long burnedLiquid,
        long burnedEscrowed,
        long burned
    ) {}

    /** Result of applying flat Sybil-invariant demurrage to arbitrary-precision balances. */
    public record BigDemurrageResult(
        BigInteger newLiquid,
        BigInteger newEscrowed,
        BigInteger burnedLiquid,
        BigInteger burnedEscrowed,
        BigInteger burned
    ) {}

    /** One peer affected by bidirectional tree audit elevation. */
    public record TreeElevationTarget(String peerId, int depth, int boostBps) {}

    /** Deterministic summary snapshot of an {@link AdaptiveAuditEngine}. */
    public record R4AuditSummary(
        String room,
        int activePeers,
        int graduatedPeers,
        int barredDebtPeers,
        long totalSlashes,
        int residualBondFloorBps,
        int sybilDemurrageBps,
        List<PeerAuditSnapshot> peers
    ) {}

    /** Result of consuming an invite bond once during slashing. */
    public record BondSlashOutcome(String inviter, long effectiveSlashed, long originalStake) {}

    // ------------------------------------------------------------------------
    // Cryptographic & Arithmetic Primitives
    // ------------------------------------------------------------------------

    /**
     * Domain-separated SHA-256 lowercase hex digest: {@code SHA-256(utf8(domain) || 0x00 || payload)}.
     */
    public static String sha256DomainHex(String domain, byte[] payload) {
        if (domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("kairos r4: domain must be non-empty and must not contain NUL bytes");
        }
        Objects.requireNonNull(payload, "payload");
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0x00);
            md.update(payload);
            return hexEncode(md.digest());
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    /** Convenience overload hashing a UTF-8 string payload with domain separation. */
    public static String sha256DomainHex(String domain, String payload) {
        Objects.requireNonNull(payload, "payload");
        return sha256DomainHex(domain, payload.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Computes the deterministic SHA-256 audit sampling bucket in {@code [0, 9999]}:
     * {@code u64_be(SHA-256("kairos-audit-select-v2|" + room + "|" + genesisId + "|" + jobId + "|" + workerId + "|" + epochEntropy)[0..8]) % 10000}.
     *
     * <p>Strictly rejects {@code |} delimiter characters across all inputs to prevent field-boundary injection.
     */
    public static int computeAuditBucket(
        String room,
        String genesisId,
        String jobId,
        String workerId,
        String epochEntropy
    ) {
        String r = requireCleanId(room, "room");
        String g = requireCleanId(genesisId, "genesisId");
        String jid = requireCleanId(jobId, "jobId");
        String wid = requireCleanId(workerId, "workerId");
        rejectPipe(epochEntropy, "epochEntropy");

        String msg = "kairos-audit-select-v2|" + r + "|" + g + "|" + jid + "|" + wid + "|" + epochEntropy;
        try {
            byte[] sum = MessageDigest.getInstance("SHA-256").digest(msg.getBytes(StandardCharsets.UTF_8));
            long raw64 = ByteBuffer.wrap(sum, 0, 8).getLong();
            return (int) Long.remainderUnsigned(raw64, BPS_DENOMINATOR);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    /** Computes {@code floor(x * bps / 10_000)} for non-negative {@code x} without 64-bit overflow. */
    public static long mulDivBps(long x, int bps) {
        if (x <= 0L || bps <= 0) {
            return 0L;
        }
        if (bps >= BPS_DENOMINATOR) {
            return x;
        }
        long b = bps;
        return (x / BPS_DENOMINATOR) * b + ((x % BPS_DENOMINATOR) * b) / BPS_DENOMINATOR;
    }

    static String hexEncode(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0x0F, 16));
            sb.append(Character.forDigit(b & 0x0F, 16));
        }
        return sb.toString();
    }

    private static boolean isAsciiWhitespace(char c) {
        return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\u000B';
    }

    static String trimAsciiWhitespace(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && isAsciiWhitespace(value.charAt(start))) {
            start++;
        }
        while (end > start && isAsciiWhitespace(value.charAt(end - 1))) {
            end--;
        }
        return (start == 0 && end == value.length()) ? value : value.substring(start, end);
    }

    static String requireCleanId(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException("kairos r4: null " + label);
        }
        if (value.indexOf('|') >= 0 || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("kairos r4: " + label + " must not contain '|' or NUL");
        }
        String trimmed = trimAsciiWhitespace(value);
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("kairos r4: empty " + label);
        }
        if (trimmed.getBytes(StandardCharsets.UTF_8).length > MAX_JOB_ID_LEN) {
            throw new IllegalArgumentException("kairos r4: " + label + " exceeds " + MAX_JOB_ID_LEN + " UTF-8 bytes");
        }
        return trimmed;
    }

    static void rejectPipe(String value, String label) {
        if (value == null) {
            throw new IllegalArgumentException("kairos r4: null " + label);
        }
        if (value.indexOf('|') >= 0 || value.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("kairos r4: " + label + " must not contain '|' delimiter or NUL");
        }
    }

    private static void requirePositiveLong(long value, String label) {
        if (value <= 0L) {
            throw new IllegalArgumentException("kairos r4: " + label + " must be positive (got " + value + ")");
        }
    }

    private static void requirePositiveBps(int value, String label) {
        if (value <= 0 || value > BPS_DENOMINATOR) {
            throw new IllegalArgumentException(
                "kairos r4: " + label + " must be in [1.." + BPS_DENOMINATOR + "] (got " + value + ")");
        }
    }

    private static long saturatingAdd(long a, long b) {
        if (b > 0L && a > Long.MAX_VALUE - b) {
            return Long.MAX_VALUE;
        }
        return a + b;
    }

    // ------------------------------------------------------------------------
    // Flat Sybil-Invariant Demurrage (Audit H5)
    // ------------------------------------------------------------------------

    /**
     * Flat Sybil-invariant demurrage applied symmetrically over {@code (liquid + escrowed)} balances.
     *
     * <p>Uses overflow-free quotient/remainder decomposition across the full signed 64-bit range
     * ({@code 0..Long.MAX_VALUE}) and arbitrary-precision {@link BigInteger} for unbounded ledgers.
     */
    public static final class SybilInvariantDemurrage {
        private SybilInvariantDemurrage() {}

        public static DemurrageResult apply(long liquidCents, long escrowedCents, int demurrageBps) {
            long liq = Math.max(0L, liquidCents);
            long esc = Math.max(0L, escrowedCents);
            int bps = Math.max(0, Math.min(BPS_DENOMINATOR, demurrageBps));
            if (bps == 0) {
                return new DemurrageResult(liq, esc, 0L, 0L, 0L);
            }
            long burnLiq = mulDivBps(liq, bps);
            long burnEsc = mulDivBps(esc, bps);
            long totalBurn = saturatingAdd(burnLiq, burnEsc);
            return new DemurrageResult(liq - burnLiq, esc - burnEsc, burnLiq, burnEsc, totalBurn);
        }

        public static BigDemurrageResult applyBigInteger(
            BigInteger liquid,
            BigInteger escrowed,
            int demurrageBps
        ) {
            Objects.requireNonNull(liquid, "liquid");
            Objects.requireNonNull(escrowed, "escrowed");
            BigInteger liq = liquid.signum() < 0 ? BigInteger.ZERO : liquid;
            BigInteger esc = escrowed.signum() < 0 ? BigInteger.ZERO : escrowed;
            int bps = Math.max(0, Math.min(BPS_DENOMINATOR, demurrageBps));
            if (bps == 0) {
                return new BigDemurrageResult(liq, esc, BigInteger.ZERO, BigInteger.ZERO, BigInteger.ZERO);
            }
            BigInteger b = BigInteger.valueOf(bps);
            BigInteger burnLiq = liq.multiply(b).divide(BIG_BPS_DENOM);
            BigInteger burnEsc = esc.multiply(b).divide(BIG_BPS_DENOM);
            return new BigDemurrageResult(
                liq.subtract(burnLiq),
                esc.subtract(burnEsc),
                burnLiq,
                burnEsc,
                burnLiq.add(burnEsc)
            );
        }
    }

    // ------------------------------------------------------------------------
    // Staked Probation Tree (Sleeper-Cell Floor + 3-Hop Bidirectional Elevation)
    // ------------------------------------------------------------------------

    /**
     * Tracks staked invitation bonds (with permanent 20% residual sleeper-cell floor past Day 365,
     * single-slash lock, and backdate prevention) and 3-hop bidirectional audit elevation.
     */
    public static final class StakedProbationTree {
        private final long fullBondDays;
        private final long taperEndDays;
        private final int residualBondBps;
        private final int maxFlagDepth;

        private final Map<String, String> parents = new HashMap<>();
        private final Map<String, List<String>> children = new HashMap<>();
        private final Map<String, MutableBond> bonds = new HashMap<>();

        private static final class MutableBond {
            final String inviter;
            final String invitee;
            final long stakedReputation;
            final long createdDay;
            boolean active;
            boolean slashed;

            MutableBond(String inviter, String invitee, long stakedReputation, long createdDay) {
                this.inviter = inviter;
                this.invitee = invitee;
                this.stakedReputation = stakedReputation;
                this.createdDay = createdDay;
                this.active = true;
                this.slashed = false;
            }

            InviteBondSnapshot snapshot() {
                return new InviteBondSnapshot(inviter, invitee, stakedReputation, createdDay, active, slashed);
            }
        }

        public StakedProbationTree() {
            this(90L, 365L, DEFAULT_RESIDUAL_BOND_BPS, MAX_TREE_FLAG_DEPTH);
        }

        public StakedProbationTree(long fullBondDays, long taperEndDays, int residualBondBps, int maxFlagDepth) {
            requirePositiveLong(fullBondDays, "fullBondDays");
            requirePositiveLong(taperEndDays, "taperEndDays");
            if (taperEndDays < fullBondDays) {
                throw new IllegalArgumentException("kairos r4: taperEndDays must be >= fullBondDays");
            }
            requirePositiveBps(residualBondBps, "residualBondBps");
            if (maxFlagDepth <= 0) {
                throw new IllegalArgumentException("kairos r4: maxFlagDepth must be positive");
            }
            this.fullBondDays = fullBondDays;
            this.taperEndDays = taperEndDays;
            this.residualBondBps = residualBondBps;
            this.maxFlagDepth = maxFlagDepth;
        }

        public long fullBondDays() { return fullBondDays; }
        public long taperEndDays() { return taperEndDays; }
        public int residualBondBps() { return residualBondBps; }
        public int maxFlagDepth() { return maxFlagDepth; }

        /**
         * Computes remaining slashable stake for a bond at {@code currentDay}, preserving a permanent
         * residual floor (default {@code 20% / 2,000 bps}) past {@code taperEndDays}.
         *
         * <p>Hardened against negative {@code createdDay}, negative {@code currentDay}, backdated
         * {@code currentDay < createdDay}, negative taper bounds (Round-4 H6), and {@code Long.MAX_VALUE}
         * multiplication overflow.
         */
        public static long effectiveStakeWithResidualFloor(
            InviteBondSnapshot bond,
            long currentDay,
            long fullBondDays,
            long taperEndDays,
            int residualBondBps
        ) {
            Objects.requireNonNull(bond, "bond");
            if (bond.createdDay() < 0L) {
                throw new IllegalArgumentException("kairos r4: bond.createdDay must be non-negative");
            }
            if (currentDay < 0L) {
                throw new IllegalArgumentException("kairos r4: currentDay must be non-negative");
            }
            if (currentDay < bond.createdDay()) {
                throw new IllegalArgumentException(
                    "kairos r4: currentDay (" + currentDay + ") cannot precede bond.createdDay (" + bond.createdDay() + ")");
            }
            if (bond.slashed() || bond.stakedReputation() <= 0L) {
                return 0L;
            }
            int bps = Math.max(0, Math.min(BPS_DENOMINATOR, residualBondBps));
            long stake = bond.stakedReputation();
            long floor = mulDivBps(stake, bps);
            if (!bond.active()) {
                return floor;
            }
            long elapsed = currentDay - bond.createdDay();
            long fullDays = Math.max(0L, fullBondDays);
            if (elapsed <= fullDays) {
                return stake;
            }
            if (taperEndDays <= 0L || taperEndDays <= fullDays || elapsed >= taperEndDays) {
                return floor;
            }
            long span = taperEndDays - fullDays;
            long rem = taperEndDays - elapsed;
            BigInteger delta = BigInteger.valueOf(stake - floor)
                .multiply(BigInteger.valueOf(rem))
                .divide(BigInteger.valueOf(span));
            long tapered = Math.addExact(floor, delta.longValueExact());
            return Math.max(floor, tapered);
        }

        public InviteBondSnapshot recordInvite(String inviterId, String inviteeId, long day, long stakedReputation) {
            String inviter = requireCleanId(inviterId, "inviterId");
            String invitee = requireCleanId(inviteeId, "inviteeId");
            if (inviter.equals(invitee)) {
                throw new IllegalArgumentException("kairos r4: peer cannot invite itself");
            }
            if (day < 0L) {
                throw new IllegalArgumentException("kairos r4: day must be non-negative");
            }
            requirePositiveLong(stakedReputation, "stakedReputation");
            if (bonds.containsKey(invitee)) {
                throw new IllegalArgumentException("kairos r4: invite bond already exists for " + invitee);
            }
            if (bonds.size() >= MAX_PEERS) {
                throw new IllegalStateException("kairos r4: maximum bond capacity (" + MAX_PEERS + ") reached");
            }
            parents.put(invitee, inviter);
            children.computeIfAbsent(inviter, k -> new ArrayList<>()).add(invitee);
            MutableBond b = new MutableBond(inviter, invitee, stakedReputation, day);
            bonds.put(invitee, b);
            return b.snapshot();
        }

        public Optional<InviteBondSnapshot> getBond(String inviteeId) {
            if (inviteeId == null || inviteeId.indexOf('|') >= 0 || inviteeId.indexOf('\0') >= 0) {
                return Optional.empty();
            }
            MutableBond b = bonds.get(trimAsciiWhitespace(inviteeId));
            return b == null ? Optional.empty() : Optional.of(b.snapshot());
        }

        public Optional<String> getInviter(String peerId) {
            if (peerId == null || peerId.indexOf('|') >= 0 || peerId.indexOf('\0') >= 0) {
                return Optional.empty();
            }
            return Optional.ofNullable(parents.get(trimAsciiWhitespace(peerId)));
        }

        public List<String> getChildren(String peerId) {
            if (peerId == null || peerId.indexOf('|') >= 0 || peerId.indexOf('\0') >= 0) {
                return List.of();
            }
            List<String> kids = children.get(trimAsciiWhitespace(peerId));
            return kids == null ? List.of() : Collections.unmodifiableList(new ArrayList<>(kids));
        }

        public long effectiveBondStake(String inviteeId, long currentDay) {
            String id = requireCleanId(inviteeId, "inviteeId");
            if (currentDay < 0L) {
                throw new IllegalArgumentException("kairos r4: currentDay must be non-negative");
            }
            MutableBond b = bonds.get(id);
            if (b == null) {
                return 0L;
            }
            return effectiveStakeWithResidualFloor(b.snapshot(), currentDay, fullBondDays, taperEndDays, residualBondBps);
        }

        /**
         * One-time bond slash (Round-3 C3): consumes an unslashed bond once and marks it
         * {@code slashed = true, active = false}. Repeated calls return {@link Optional#empty()}.
         */
        public Optional<BondSlashOutcome> slashBond(String inviteeId, long currentDay) {
            if (currentDay < 0L) {
                throw new IllegalArgumentException("kairos r4: currentDay must be non-negative");
            }
            if (inviteeId == null || inviteeId.indexOf('|') >= 0 || inviteeId.indexOf('\0') >= 0) {
                return Optional.empty();
            }
            MutableBond b = bonds.get(trimAsciiWhitespace(inviteeId));
            if (b == null || b.slashed) {
                return Optional.empty();
            }
            long eff = effectiveStakeWithResidualFloor(
                b.snapshot(), currentDay, fullBondDays, taperEndDays, residualBondBps);
            b.slashed = true;
            b.active = false;
            return Optional.of(new BondSlashOutcome(b.inviter, eff, b.stakedReputation));
        }

        /**
         * Bidirectional BFS up to {@code maxFlagDepth} hops (ancestors AND descendants) with
         * halving depth decay ({@code initialBoostBps >> depth}: 50%, 25%, 12.5%).
         */
        public List<TreeElevationTarget> computeBidirectionalElevation(String originId, int initialBoostBps) {
            String origin = requireCleanId(originId, "originId");
            record Hop(String id, int depth) {}
            List<TreeElevationTarget> targets = new ArrayList<>();
            Set<String> visited = new HashSet<>();
            visited.add(origin);
            Deque<Hop> queue = new ArrayDeque<>();
            queue.addLast(new Hop(origin, 0));

            while (!queue.isEmpty()) {
                Hop cur = queue.removeFirst();
                if (cur.depth() >= maxFlagDepth) {
                    continue;
                }
                int nextDepth = cur.depth() + 1;
                int boostBps = (initialBoostBps <= 0 || nextDepth >= 31) ? 0 : (initialBoostBps >> nextDepth);
                if (boostBps <= 0) {
                    continue;
                }
                List<String> neighbors = new ArrayList<>();
                String parent = parents.get(cur.id());
                if (parent != null) {
                    neighbors.add(parent);
                }
                List<String> kids = children.get(cur.id());
                if (kids != null) {
                    neighbors.addAll(kids);
                }
                for (String nb : neighbors) {
                    if (!visited.add(nb)) {
                        continue;
                    }
                    targets.add(new TreeElevationTarget(nb, nextDepth, boostBps));
                    queue.addLast(new Hop(nb, nextDepth));
                }
            }
            return Collections.unmodifiableList(targets);
        }
    }

    // ------------------------------------------------------------------------
    // Adaptive Audit Engine (Unified R4 Economic Security Controller)
    // ------------------------------------------------------------------------

    /**
     * Unified Kairos Rails R4 adaptive audit, probation, reputation-debt, and demurrage engine.
     */
    public static final class AdaptiveAuditEngine {
        private final EngineConfig config;
        private final StakedProbationTree probationTree;
        private final Map<String, MutablePeer> peers = new LinkedHashMap<>();
        private final Map<String, AuditVerdict> resolvedJobs = new LinkedHashMap<>();

        private static final class MutablePeer {
            final String peerId;
            final String invitedBy;
            final String lineageRoot;
            final long joinedDay;
            long reputation;
            long reputationDebt;
            long stakedRepLocked;
            boolean graduated;
            long consecutiveCleanAudits;
            long verifiedJobs;
            long slashCount;
            int auditBoostBps;
            int currentAuditRateBps;
            boolean e1DispatchEligible;

            MutablePeer(
                String peerId,
                String invitedBy,
                String lineageRoot,
                long joinedDay,
                long reputation,
                boolean graduated
            ) {
                this.peerId = peerId;
                this.invitedBy = invitedBy;
                this.lineageRoot = lineageRoot;
                this.joinedDay = joinedDay;
                this.reputation = reputation;
                this.graduated = graduated;
            }

            PeerAuditSnapshot snapshot() {
                return new PeerAuditSnapshot(
                    peerId,
                    invitedBy,
                    lineageRoot,
                    joinedDay,
                    reputation,
                    reputationDebt,
                    stakedRepLocked,
                    graduated,
                    consecutiveCleanAudits,
                    verifiedJobs,
                    slashCount,
                    auditBoostBps,
                    currentAuditRateBps,
                    e1DispatchEligible
                );
            }
        }

        public AdaptiveAuditEngine() {
            this(EngineConfig.defaults());
        }

        public AdaptiveAuditEngine(String room, String genesisId) {
            this(EngineConfig.forRoom(room, genesisId));
        }

        public AdaptiveAuditEngine(EngineConfig config) {
            this.config = Objects.requireNonNull(config, "config");
            this.probationTree = new StakedProbationTree(
                config.fullBondDays(),
                config.taperEndDays(),
                config.residualBondBps(),
                config.maxTreeFlagDepth()
            );
        }

        /** Creates the canonical 4-node Kairos R4 conformance mesh. */
        public static AdaptiveAuditEngine createDefaultMesh() {
            AdaptiveAuditEngine engine = new AdaptiveAuditEngine();
            engine.registerFounder("peer-alpha-01", 0L, 500L);
            engine.registerFounder("peer-beta-02", 0L, 500L);
            engine.invitePeer("peer-alpha-01", "peer-gamma-03", 10L, 100L);
            engine.invitePeer("peer-beta-02", "peer-delta-04", 30L, 80L);
            return engine;
        }

        public EngineConfig config() { return config; }
        public int peerCount() { return peers.size(); }
        public int resolvedJobCount() { return resolvedJobs.size(); }

        public PeerAuditSnapshot registerFounder(String peerId, long day, long initialRep) {
            String id = requireCleanId(peerId, "peerId");
            if (day < 0L || initialRep < 0L) {
                throw new IllegalArgumentException("kairos r4: day and initialRep must be non-negative");
            }
            if (peers.containsKey(id)) {
                throw new IllegalArgumentException("kairos r4: duplicate peer \"" + id + "\"");
            }
            if (peers.size() >= MAX_PEERS) {
                throw new IllegalStateException("kairos r4: maximum peer capacity (" + MAX_PEERS + ") reached");
            }
            String lineageRoot = sha256DomainHex("kairos-founder-lineage-v2", config.room() + "|" + id);
            MutablePeer p = new MutablePeer(id, "", lineageRoot, day, initialRep, true);
            refreshDerived(p);
            peers.put(id, p);
            return p.snapshot();
        }

        public PeerAuditSnapshot invitePeer(String inviterId, String inviteeId, long day, long stakeRep) {
            String invKey = requireCleanId(inviterId, "inviterId");
            String id = requireCleanId(inviteeId, "inviteeId");
            if (day < 0L || stakeRep <= 0L) {
                throw new IllegalArgumentException("kairos r4: day must be >= 0 and stakeRep > 0");
            }
            if (invKey.equals(id)) {
                throw new IllegalArgumentException("kairos r4: peer cannot invite itself");
            }
            MutablePeer inviter = peers.get(invKey);
            if (inviter == null) {
                throw new IllegalArgumentException("kairos r4: unknown inviter \"" + invKey + "\"");
            }
            if (day < inviter.joinedDay) {
                throw new IllegalArgumentException(
                    "kairos r4: day (" + day + ") cannot precede inviter.joinedDay (" + inviter.joinedDay + ")");
            }
            if (peers.containsKey(id)) {
                throw new IllegalArgumentException("kairos r4: duplicate peer \"" + id + "\"");
            }
            if (peers.size() >= MAX_PEERS) {
                throw new IllegalStateException("kairos r4: maximum peer capacity (" + MAX_PEERS + ") reached");
            }
            // Audit C3: Strictly enforce unencumbered unlocked reputation (blocks rehypothecation)
            long available = inviter.reputation - inviter.stakedRepLocked;
            if (inviter.reputationDebt > 0L || stakeRep > available) {
                throw new IllegalStateException(
                    "kairos r4: inviter lacks available unencumbered reputation to stake invite bond"
                        + " (available=" + available + ", requested=" + stakeRep + ")");
            }

            long nextLocked = Math.addExact(inviter.stakedRepLocked, stakeRep);
            probationTree.recordInvite(inviter.peerId, id, day, stakeRep);
            inviter.stakedRepLocked = nextLocked;

            MutablePeer invitee = new MutablePeer(id, inviter.peerId, inviter.lineageRoot, day, 20L, false);
            refreshDerived(invitee);
            peers.put(id, invitee);
            return invitee.snapshot();
        }

        public Optional<PeerAuditSnapshot> getPeer(String peerId) {
            if (peerId == null || peerId.indexOf('|') >= 0 || peerId.indexOf('\0') >= 0) {
                return Optional.empty();
            }
            MutablePeer p = peers.get(trimAsciiWhitespace(peerId));
            return p == null ? Optional.empty() : Optional.of(p.snapshot());
        }

        public Optional<InviteBondSnapshot> getBond(String inviteeId) {
            return probationTree.getBond(inviteeId);
        }

        public long effectiveBondStake(String inviteeId, long currentDay) {
            return probationTree.effectiveBondStake(inviteeId, currentDay);
        }

        public int computeAuditRateBps(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            MutablePeer p = peers.get(id);
            if (p == null) {
                throw new IllegalArgumentException("kairos r4: unknown peer \"" + id + "\"");
            }
            return computeAuditRate(p);
        }

        public boolean isE1DispatchEligible(String peerId) {
            String id = requireCleanId(peerId, "peerId");
            MutablePeer p = peers.get(id);
            if (p == null) {
                throw new IllegalArgumentException("kairos r4: unknown peer \"" + id + "\"");
            }
            return p.reputationDebt == 0L;
        }

        public int computeAuditBucket(String jobId, String workerId, String epochEntropy) {
            return KairosR4Engine.computeAuditBucket(config.room(), config.genesisId(), jobId, workerId, epochEntropy);
        }

        public boolean shouldAuditJob(String jobId, String workerId, String epochEntropy) {
            String cleanJobId = requireCleanId(jobId, "jobId");
            String cleanWorkerId = requireCleanId(workerId, "workerId");
            rejectPipe(epochEntropy, "epochEntropy");
            int rate = computeAuditRateBps(cleanWorkerId);
            int bucket = computeAuditBucket(cleanJobId, cleanWorkerId, epochEntropy);
            return bucket < rate;
        }

        public AuditResolution resolveAuditedJob(String jobId, String workerId, boolean diverged, long currentDay) {
            String cleanJobId = requireCleanId(jobId, "jobId");
            String cleanWorkerId = requireCleanId(workerId, "workerId");
            if (currentDay < 0L) {
                throw new IllegalArgumentException("kairos r4: currentDay must be non-negative");
            }
            if (resolvedJobs.containsKey(cleanJobId)) {
                throw new IllegalStateException("kairos r4: job \"" + cleanJobId + "\" already resolved");
            }
            MutablePeer p = peers.get(cleanWorkerId);
            if (p == null) {
                throw new IllegalArgumentException("kairos r4: unknown worker \"" + cleanWorkerId + "\"");
            }

            // Atomic pre-check before mutating any state: reject backdated day < bond.createdDay or peer.joinedDay
            Optional<InviteBondSnapshot> existingBond = probationTree.getBond(cleanWorkerId);
            if (existingBond.isPresent() && currentDay < existingBond.get().createdDay()) {
                throw new IllegalArgumentException(
                    "kairos r4: currentDay (" + currentDay + ") cannot precede bond.createdDay ("
                        + existingBond.get().createdDay() + ")");
            }
            if (currentDay < p.joinedDay) {
                throw new IllegalArgumentException(
                    "kairos r4: currentDay (" + currentDay + ") cannot precede peer.joinedDay ("
                        + p.joinedDay + ")");
            }

            if (!diverged) {
                recordResolvedJob(cleanJobId, AuditVerdict.CLEAN);
                p.verifiedJobs += 1L;
                p.consecutiveCleanAudits += 1L;
                long gain = config.cleanRepGain();
                if (p.reputationDebt > 0L) {
                    if (gain >= p.reputationDebt) {
                        gain -= p.reputationDebt;
                        p.reputationDebt = 0L;
                    } else {
                        p.reputationDebt -= gain;
                        gain = 0L;
                    }
                }
                p.reputation = saturatingAdd(p.reputation, gain);
                if (p.auditBoostBps > 0) {
                    p.auditBoostBps = Math.max(0, p.auditBoostBps - config.cleanBoostDecayBps());
                }
                if (!p.graduated && p.verifiedJobs >= config.graduationVerifiedJobs() && p.reputationDebt == 0L) {
                    p.graduated = true;
                }
                refreshDerived(p);
                return new AuditResolution(
                    cleanJobId, cleanWorkerId, AuditVerdict.CLEAN,
                    0L, 0L, 0L, 0, p.currentAuditRateBps, p.e1DispatchEligible
                );
            }

            recordResolvedJob(cleanJobId, AuditVerdict.WORKER_SLASHED);
            p.slashCount += 1L;
            p.consecutiveCleanAudits = 0L;

            long repBurned;
            long debtAdded = 0L;
            long slashPenalty = config.divergenceRepSlash();
            if (p.reputation >= slashPenalty) {
                repBurned = slashPenalty;
                p.reputation -= slashPenalty;
            } else {
                repBurned = p.reputation;
                debtAdded = slashPenalty - p.reputation;
                p.reputation = 0L;
                p.reputationDebt = saturatingAdd(p.reputationDebt, debtAdded);
            }
            p.auditBoostBps = Math.min(BPS_DENOMINATOR, p.auditBoostBps + config.slashAuditBoostBps());
            refreshDerived(p);

            // Round-3 C3: One-time bond slash & locked-stake unlock
            long bondSlashed = 0L;
            Optional<BondSlashOutcome> outcome = probationTree.slashBond(cleanWorkerId, currentDay);
            if (outcome.isPresent()) {
                BondSlashOutcome s = outcome.get();
                MutablePeer inv = peers.get(s.inviter());
                if (inv != null) {
                    inv.stakedRepLocked = Math.max(0L, inv.stakedRepLocked - s.originalStake());
                    if (s.effectiveSlashed() > 0L) {
                        bondSlashed = s.effectiveSlashed();
                        if (inv.reputation >= bondSlashed) {
                            inv.reputation -= bondSlashed;
                        } else {
                            inv.reputationDebt = saturatingAdd(inv.reputationDebt, bondSlashed - inv.reputation);
                            inv.reputation = 0L;
                        }
                    }
                    refreshDerived(inv);
                }
            }

            List<TreeElevationTarget> targets =
                probationTree.computeBidirectionalElevation(cleanWorkerId, config.slashAuditBoostBps());
            int propagated = 0;
            for (TreeElevationTarget target : targets) {
                MutablePeer np = peers.get(target.peerId());
                if (np == null) {
                    continue;
                }
                np.auditBoostBps = Math.min(BPS_DENOMINATOR, np.auditBoostBps + target.boostBps());
                refreshDerived(np);
                propagated++;
            }

            return new AuditResolution(
                cleanJobId, cleanWorkerId, AuditVerdict.WORKER_SLASHED,
                repBurned, debtAdded, bondSlashed, propagated, p.currentAuditRateBps, p.e1DispatchEligible
            );
        }

        public AuditResolution resolveAuditorSlash(String jobId, String auditorId) {
            String cleanJobId = requireCleanId(jobId, "jobId");
            String cleanAuditorId = requireCleanId(auditorId, "auditorId");
            if (resolvedJobs.containsKey(cleanJobId)) {
                throw new IllegalStateException("kairos r4: job \"" + cleanJobId + "\" already resolved");
            }
            MutablePeer p = peers.get(cleanAuditorId);
            if (p == null) {
                throw new IllegalArgumentException("kairos r4: unknown auditor \"" + cleanAuditorId + "\"");
            }

            recordResolvedJob(cleanJobId, AuditVerdict.AUDITOR_SLASHED);
            p.slashCount += 1L;
            p.consecutiveCleanAudits = 0L;

            long repBurned;
            long debtAdded = 0L;
            long slashPenalty = config.divergenceRepSlash();
            if (p.reputation >= slashPenalty) {
                repBurned = slashPenalty;
                p.reputation -= slashPenalty;
            } else {
                repBurned = p.reputation;
                debtAdded = slashPenalty - p.reputation;
                p.reputation = 0L;
                p.reputationDebt = saturatingAdd(p.reputationDebt, debtAdded);
            }
            p.auditBoostBps = Math.min(BPS_DENOMINATOR, p.auditBoostBps + config.slashAuditBoostBps());
            refreshDerived(p);

            return new AuditResolution(
                cleanJobId, cleanAuditorId, AuditVerdict.AUDITOR_SLASHED,
                repBurned, debtAdded, 0L, 0, p.currentAuditRateBps, p.e1DispatchEligible
            );
        }

        public DemurrageResult applyDemurrage(long liquidCents, long escrowedCents) {
            return SybilInvariantDemurrage.apply(liquidCents, escrowedCents, config.demurrageBps());
        }

        public R4AuditSummary summary() {
            int graduated = 0;
            int barred = 0;
            long totalSlashes = 0L;
            List<PeerAuditSnapshot> list = new ArrayList<>(peers.size());
            for (MutablePeer p : peers.values()) {
                if (p.graduated) {
                    graduated++;
                }
                if (p.reputationDebt > 0L) {
                    barred++;
                }
                totalSlashes += p.slashCount;
                list.add(p.snapshot());
            }
            return new R4AuditSummary(
                config.room(),
                peers.size(),
                graduated,
                barred,
                totalSlashes,
                probationTree.residualBondBps(),
                config.demurrageBps(),
                Collections.unmodifiableList(list)
            );
        }

        private void recordResolvedJob(String jobId, AuditVerdict verdict) {
            if (resolvedJobs.size() >= MAX_RESOLVED_JOBS) {
                Iterator<String> it = resolvedJobs.keySet().iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            resolvedJobs.put(jobId, verdict);
        }

        private int computeAuditRate(MutablePeer p) {
            if (p.reputationDebt > 0L || (p.graduated && p.reputation == 0L)) {
                return BPS_DENOMINATOR;
            }
            int base = p.graduated
                ? Math.max(config.baseRateBps(), config.minFloorBps())
                : config.probationRateBps();
            return Math.min(BPS_DENOMINATOR, base + p.auditBoostBps);
        }

        private void refreshDerived(MutablePeer p) {
            p.currentAuditRateBps = computeAuditRate(p);
            p.e1DispatchEligible = (p.reputationDebt == 0L);
        }
    }
}
