/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 */
package org.kairos.rails;

import java.io.BufferedInputStream;
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.kairos.rails.KairosR4Engine.AdaptiveAuditEngine;
import org.kairos.rails.KairosR4Engine.AuditResolution;
import org.kairos.rails.KairosR4Engine.BigDemurrageResult;
import org.kairos.rails.KairosR4Engine.PeerAuditSnapshot;
import org.kairos.rails.KairosR4Engine.R4AuditSummary;
import org.kairos.rails.KairosR4Engine.SybilInvariantDemurrage;

/**
 * Hardened zero-dependency JDK 21 NDJSON stdio IPC sidecar for Kairos Rails R4.
 *
 * <p>Requires ONLY JDK modules {@code java.base} and {@code jdk.crypto.ec} (SunEC NIST P-256),
 * enabling deployment inside an ultra-slim {@code jlink} distroless container runtime.
 *
 * <p>Security Hardening Guarantees:
 * <ul>
 *   <li>Bounded byte-level NDJSON line reader ({@value #MAX_LINE_BYTES} byte cap BEFORE heap
 *       materialization; prevents OOM DoS and preserves exact LF/CRLF semantics).</li>
 *   <li>Strict UTF-8 decoding ({@link CodingErrorAction#REPORT}; rejects malformed, overlong,
 *       and CESU-8 surrogate byte sequences rather than substituting U+FFFD).</li>
 *   <li>Strict zero-dependency RFC 8259 recursive-descent JSON parser:
 *       <ul>
 *         <li>Validates exact 4 ASCII hex digits on 4-hex Unicode escapes, decodes valid UTF-16
 *             surrogate pairs, rejects all unpaired surrogates, and rejects unescaped control
 *             characters {@code < 0x20}.</li>
 *         <li>Strictly enforces max nesting depth ({@value #MAX_JSON_DEPTH}), including empty
 *             containers {@code {}} / {@code []} at depth 17.</li>
 *         <li>Strictly rejects duplicate keys at every object nesting level (eliminates cross-runtime
 *             JSON parsing differentials).</li>
 *         <li>Rejects trailing tokens and malformed/oversized numbers ({@code 01}, {@code +1},
 *             {@code 123abc}, {@code NaN}, {@code Infinity}, {@code > 1024} chars).</li>
 *       </ul>
 *   </li>
 *   <li>Canonical IEEE P1363 NIST P-256 low-S ECDSA signing and verification (strictly rejects
 *       malleable high-S signatures {@code s > n/2}).</li>
 *   <li>Bounded {@link BigInteger} inputs ({@code <= 64} decimal digits), bounded integers, and
 *       strictly single-line escaped NDJSON error responses.</li>
 * </ul>
 */
public final class HardenedNdjsonSidecar {
    public static final int MAX_LINE_BYTES = 65_536;
    public static final int MAX_JSON_DEPTH = 16;
    public static final int MAX_BIGINT_DIGITS = 64;
    public static final int MAX_NUMBER_CHARS = 1_024;
    public static final int MAX_PEERS = KairosR4Engine.MAX_PEERS;

    private final P256LowS.Identity identity;
    private final AdaptiveAuditEngine engine;

    public HardenedNdjsonSidecar() throws Exception {
        this(AdaptiveAuditEngine.createDefaultMesh());
    }

    public HardenedNdjsonSidecar(AdaptiveAuditEngine engine) throws Exception {
        this.identity = P256LowS.generateIdentity();
        this.engine = engine;
    }

    public static void main(String[] args) throws Exception {
        HardenedNdjsonSidecar sidecar = new HardenedNdjsonSidecar();
        sidecar.serve(System.in, System.out);
    }

    public P256LowS.Identity identity() {
        return identity;
    }

    public AdaptiveAuditEngine engine() {
        return engine;
    }

    /** Serves NDJSON requests line-by-line until EOF with strict 64 KiB and UTF-8 framing. */
    public void serve(InputStream rawIn, OutputStream rawOut) throws IOException {
        InputStream in = rawIn instanceof BufferedInputStream ? rawIn : new BufferedInputStream(rawIn);
        BufferedWriter out = new BufferedWriter(new OutputStreamWriter(rawOut, StandardCharsets.UTF_8));
        while (true) {
            LineReadResult read = readBoundedLine(in, MAX_LINE_BYTES);
            if (read.eof() && read.line() == null && !read.tooLong() && !read.invalidUtf8()) {
                break;
            }
            String reply;
            if (read.tooLong()) {
                reply = errorJson("request line exceeds 64 KiB IPC bound");
            } else if (read.invalidUtf8()) {
                reply = errorJson("request line contains invalid UTF-8");
            } else {
                String line = read.line();
                if (line == null || isRfc8259Blank(line)) {
                    if (read.eof()) {
                        break;
                    }
                    continue;
                }
                try {
                    reply = dispatch(line);
                } catch (Exception ex) {
                    reply = errorJson(ex.getMessage() == null ? ex.getClass().getSimpleName() : ex.getMessage());
                }
            }
            out.write(reply);
            out.write('\n');
            out.flush();
            if (read.eof()) {
                break;
            }
        }
    }

    private static boolean isRfc8259Blank(String line) {
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (c != ' ' && c != '\t' && c != '\r' && c != '\n') {
                return false;
            }
        }
        return true;
    }

    public record LineReadResult(String line, boolean tooLong, boolean invalidUtf8, boolean eof) {}

    private static String decodeStrictUtf8(byte[] raw, int len) throws CharacterCodingException {
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
        return decoder.decode(ByteBuffer.wrap(raw, 0, len)).toString();
    }

    /**
     * Reads a single UTF-8 NDJSON line without buffering more than {@code maxBytes} bytes on heap.
     * Supports both LF and CRLF consistently at the exact {@code maxBytes} boundary; drains any
     * oversized line through {@code '\n'} or EOF so subsequent lines recover cleanly.
     */
    public static LineReadResult readBoundedLine(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(256);
        boolean sawAny = false;
        boolean overflow = false;
        boolean pendingCr = false;
        while (true) {
            int b = in.read();
            if (b == -1) {
                if (!sawAny) {
                    return new LineReadResult(null, false, false, true);
                }
                if (overflow || pendingCr) {
                    return new LineReadResult(null, true, false, true);
                }
                byte[] raw = buf.toByteArray();
                try {
                    return new LineReadResult(decodeStrictUtf8(raw, raw.length), false, false, true);
                } catch (CharacterCodingException ex) {
                    return new LineReadResult(null, false, true, true);
                }
            }
            sawAny = true;
            if (b == '\n') {
                if (overflow) {
                    return new LineReadResult(null, true, false, false);
                }
                byte[] raw = buf.toByteArray();
                int len = (!pendingCr && raw.length > 0 && raw[raw.length - 1] == '\r')
                    ? raw.length - 1
                    : raw.length;
                try {
                    return new LineReadResult(decodeStrictUtf8(raw, len), false, false, false);
                } catch (CharacterCodingException ex) {
                    return new LineReadResult(null, false, true, false);
                }
            }
            if (!overflow) {
                if (pendingCr) {
                    // '\r' at exact maxBytes not followed by '\n' exceeds maxBytes
                    overflow = true;
                    pendingCr = false;
                    buf.reset();
                } else if (buf.size() >= maxBytes) {
                    if (b == '\r') {
                        pendingCr = true;
                    } else {
                        overflow = true;
                        buf.reset();
                    }
                } else {
                    buf.write(b);
                }
            }
        }
    }

    /** Dispatches one validated JSON object request and returns a single-line JSON response. */
    public String dispatch(String line) throws Exception {
        Map<String, Object> req = new StrictJsonParser(line).parseRootObject();
        String op = requireString(req, "op");
        return switch (op) {
            case "health" -> handleHealth();
            case "sign_low_s" -> handleSignLowS(req);
            case "verify_low_s" -> handleVerifyLowS(req);
            case "validate_bft" -> handleValidateBft(req);
            case "register_founder" -> handleRegisterFounder(req);
            case "invite_peer" -> handleInvitePeer(req);
            case "audit_bucket" -> handleAuditBucket(req);
            case "resolve_job" -> handleResolveJob(req);
            case "effective_bond_stake" -> handleEffectiveBondStake(req);
            case "apply_demurrage" -> handleApplyDemurrage(req);
            case "summary" -> handleSummary();
            default -> errorJson("unsupported op: " + op);
        };
    }

    private String handleHealth() {
        return "{\"ok\":true"
            + ",\"runtime\":" + q("JDK " + System.getProperty("java.version"))
            + ",\"modules\":[\"java.base\",\"jdk.crypto.ec\"]"
            + ",\"room\":" + q(engine.config().room())
            + ",\"public_key_b64u\":" + q(identity.publicKeyBase64Url())
            + ",\"public_key_compressed_hex\":" + q(identity.compressedHex())
            + "}";
    }

    private String handleSignLowS(Map<String, Object> req) throws Exception {
        String domain = requireString(req, "domain");
        String payload = requireNonNullString(req, "payload");
        String sigHex = P256LowS.signLowS(domain, payload.getBytes(StandardCharsets.UTF_8), identity.privateKey());
        return "{\"ok\":true"
            + ",\"public_key_b64u\":" + q(identity.publicKeyBase64Url())
            + ",\"signature_hex\":" + q(sigHex)
            + "}";
    }

    private String handleVerifyLowS(Map<String, Object> req) {
        String domain = requireString(req, "domain");
        String payload = requireNonNullString(req, "payload");
        String pubKeyB64u = requireString(req, "public_key_b64u");
        String sigHex = requireString(req, "signature_hex");
        boolean valid = P256LowS.verifyLowS(domain, payload.getBytes(StandardCharsets.UTF_8), pubKeyB64u, sigHex);
        return "{\"ok\":true,\"valid\":" + valid + "}";
    }

    private String handleValidateBft(Map<String, Object> req) {
        int f = requireBoundedInt(req, "fault_bound", 0, 1024);
        int q = requireBoundedInt(req, "quorum", 1, 1024);
        int n = requireBoundedInt(req, "governor_count", 1, 1024);
        validateBftProduction(n, f, q);
        return "{\"ok\":true,\"bft_production_valid\":true,\"n\":" + n + ",\"f\":" + f + ",\"q\":" + q + "}";
    }

    private static void validateBftProduction(int n, int f, int q) {
        if (n >= 4 && f < 1) {
            throw new IllegalArgumentException("BFT production requires fault_bound f >= 1 when n >= 4");
        }
        if ((long) n <= 3L * f) {
            throw new IllegalArgumentException("BFT safety requires n > 3f");
        }
        if (2L * q <= (long) n + f) {
            throw new IllegalArgumentException("BFT quorum intersection requires 2q > n + f");
        }
        if (q > n - f) {
            throw new IllegalArgumentException("BFT liveness requires q <= n - f");
        }
    }

    private String handleRegisterFounder(Map<String, Object> req) {
        String peerId = requireString(req, "peer_id");
        long day = requireLong(req, "day");
        long initialRep = requireLong(req, "initial_rep");
        if (engine.peerCount() >= MAX_PEERS) {
            throw new IllegalStateException("kairos r4: maximum peer capacity (" + MAX_PEERS + ") reached");
        }
        PeerAuditSnapshot st = engine.registerFounder(peerId, day, initialRep);
        return "{\"ok\":true,\"peer_id\":" + q(st.peerId())
            + ",\"lineage_root\":" + q(st.lineageRoot())
            + ",\"audit_rate_bps\":" + st.currentAuditRateBps()
            + "}";
    }

    private String handleInvitePeer(Map<String, Object> req) {
        String inviter = requireString(req, "inviter_id");
        String invitee = requireString(req, "invitee_id");
        long day = requireLong(req, "day");
        long stakeRep = requireLong(req, "stake_rep");
        if (engine.peerCount() >= MAX_PEERS) {
            throw new IllegalStateException("kairos r4: maximum peer capacity (" + MAX_PEERS + ") reached");
        }
        PeerAuditSnapshot st = engine.invitePeer(inviter, invitee, day, stakeRep);
        return "{\"ok\":true,\"peer_id\":" + q(st.peerId())
            + ",\"invited_by\":" + q(st.invitedBy())
            + ",\"audit_rate_bps\":" + st.currentAuditRateBps()
            + "}";
    }

    private String handleAuditBucket(Map<String, Object> req) {
        String jobId = requireString(req, "job_id");
        String workerId = requireString(req, "worker_id");
        String entropy = requireNonNullString(req, "epoch_entropy");
        int bucket = engine.computeAuditBucket(jobId, workerId, entropy);
        int rate = engine.computeAuditRateBps(workerId);
        boolean shouldAudit = bucket < rate;
        return "{\"ok\":true,\"bucket\":" + bucket
            + ",\"audit_rate_bps\":" + rate
            + ",\"should_audit\":" + shouldAudit
            + "}";
    }

    private String handleResolveJob(Map<String, Object> req) {
        String jobId = requireString(req, "job_id");
        String workerId = requireString(req, "worker_id");
        boolean diverged = requireBoolean(req, "diverged");
        long currentDay = requireLong(req, "current_day");
        AuditResolution res = engine.resolveAuditedJob(jobId, workerId, diverged, currentDay);
        return "{\"ok\":true"
            + ",\"job_id\":" + q(res.jobId())
            + ",\"worker_id\":" + q(res.workerId())
            + ",\"verdict\":" + q(res.verdict().name())
            + ",\"rep_burned\":" + res.repBurned()
            + ",\"debt_added\":" + res.debtAdded()
            + ",\"bond_slashed\":" + res.bondSlashed()
            + ",\"propagated_peers\":" + res.propagatedPeers()
            + ",\"new_audit_rate_bps\":" + res.newAuditRateBps()
            + ",\"e1_eligible_after\":" + res.e1EligibleAfter()
            + "}";
    }

    private String handleEffectiveBondStake(Map<String, Object> req) {
        String inviteeId = requireString(req, "invitee_id");
        long currentDay = requireLong(req, "current_day");
        long effective = engine.effectiveBondStake(inviteeId, currentDay);
        String cleanInviteeId = KairosR4Engine.requireCleanId(inviteeId, "invitee_id");
        return "{\"ok\":true,\"invitee_id\":" + q(cleanInviteeId)
            + ",\"current_day\":" + currentDay
            + ",\"effective_stake\":" + effective
            + "}";
    }

    private String handleApplyDemurrage(Map<String, Object> req) {
        BigInteger liquid = requireNonNegBoundedBigInt(req, "liquid");
        BigInteger escrowed = requireNonNegBoundedBigInt(req, "escrowed");
        int bps = optBoundedInt(req, "demurrage_bps", engine.config().demurrageBps(), 0, KairosR4Engine.BPS_DENOMINATOR);
        BigDemurrageResult res = SybilInvariantDemurrage.applyBigInteger(liquid, escrowed, bps);
        return "{\"ok\":true"
            + ",\"new_liquid\":" + res.newLiquid()
            + ",\"new_escrowed\":" + res.newEscrowed()
            + ",\"burned_liquid\":" + res.burnedLiquid()
            + ",\"burned_escrowed\":" + res.burnedEscrowed()
            + ",\"burned\":" + res.burned()
            + "}";
    }

    private String handleSummary() {
        R4AuditSummary sum = engine.summary();
        return "{\"ok\":true"
            + ",\"room\":" + q(sum.room())
            + ",\"active_peers\":" + sum.activePeers()
            + ",\"graduated_peers\":" + sum.graduatedPeers()
            + ",\"barred_debt_peers\":" + sum.barredDebtPeers()
            + ",\"total_slashes\":" + sum.totalSlashes()
            + ",\"residual_bond_floor_bps\":" + sum.residualBondFloorBps()
            + ",\"sybil_demurrage_bps\":" + sum.sybilDemurrageBps()
            + "}";
    }

    // ------------------------------------------------------------------------
    // Field Extraction & Strict Bounds Helpers
    // ------------------------------------------------------------------------

    private static String requireNonNullString(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof String s)) {
            throw new IllegalArgumentException("missing string field: " + key);
        }
        return s;
    }

    private static String requireString(Map<String, Object> m, String key) {
        String s = requireNonNullString(m, key);
        if (s.isEmpty()) {
            throw new IllegalArgumentException("missing non-empty string field: " + key);
        }
        return s;
    }

    private static boolean requireBoolean(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof Boolean b)) {
            throw new IllegalArgumentException("missing boolean field: " + key);
        }
        return b;
    }

    private static BigInteger requireNonNegBoundedBigInt(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof JsonNumber num)) {
            throw new IllegalArgumentException("missing integer field: " + key);
        }
        String raw = num.raw();
        if (!num.isInteger() || raw.startsWith("-") || raw.length() > MAX_BIGINT_DIGITS) {
            throw new IllegalArgumentException("field " + key + " must be a non-negative bounded integer (<= 64 digits)");
        }
        return new BigInteger(raw);
    }

    private static int requireBoundedInt(Map<String, Object> m, String key, int min, int max) {
        long v = requireLong(m, key);
        if (v < min || v > max) {
            throw new IllegalArgumentException("field " + key + " out of bounds [" + min + ".." + max + "]");
        }
        return (int) v;
    }

    private static int optBoundedInt(Map<String, Object> m, String key, int fallback, int min, int max) {
        if (!m.containsKey(key)) {
            return fallback;
        }
        return requireBoundedInt(m, key, min, max);
    }

    private static long requireLong(Map<String, Object> m, String key) {
        Object v = m.get(key);
        if (!(v instanceof JsonNumber num) || !num.isInteger()) {
            throw new IllegalArgumentException("missing integer field: " + key);
        }
        return Long.parseLong(num.raw());
    }

    static double optFiniteNonNegDouble(Map<String, Object> m, String key, double fallback) {
        if (!m.containsKey(key)) {
            return fallback;
        }
        Object v = m.get(key);
        if (!(v instanceof JsonNumber num)) {
            throw new IllegalArgumentException("field " + key + " must be a finite number");
        }
        double d = Double.parseDouble(num.raw());
        if (!Double.isFinite(d) || d < 0.0) {
            throw new IllegalArgumentException("field " + key + " must be finite and >= 0");
        }
        return d == 0.0 ? 0.0 : d;
    }

    private static String errorJson(String msg) {
        return "{\"ok\":false,\"error\":" + q(msg) + "}";
    }

    private static String q(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    // ------------------------------------------------------------------------
    // Pure JDK 21 SunEC NIST P-256 Canonical Low-S ECDSA (jdk.crypto.ec)
    // ------------------------------------------------------------------------

    /** Canonical IEEE P1363 NIST P-256 low-S signing and verification using JDK 21 {@code jdk.crypto.ec}. */
    public static final class P256LowS {
        private static final BigInteger P256_ORDER = new BigInteger(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
        private static final BigInteger P256_HALF_ORDER = P256_ORDER.shiftRight(1);
        private static final ECParameterSpec P256_SPEC = initP256Spec();

        private P256LowS() {}

        private static ECParameterSpec initP256Spec() {
            try {
                AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
                params.init(new ECGenParameterSpec("secp256r1"));
                return params.getParameterSpec(ECParameterSpec.class);
            } catch (Exception ex) {
                throw new ExceptionInInitializerError(ex);
            }
        }

        public record Identity(
            PrivateKey privateKey,
            ECPublicKey publicKey,
            String publicKeyBase64Url,
            String compressedHex
        ) {}

        public static Identity generateIdentity() throws Exception {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair kp = kpg.generateKeyPair();
            ECPublicKey pub = (ECPublicKey) kp.getPublic();
            byte[] uncompressed = encodeUncompressedPoint(pub.getW());
            byte[] compressed = encodeCompressedPoint(pub.getW());
            return new Identity(
                kp.getPrivate(),
                pub,
                Base64.getUrlEncoder().withoutPadding().encodeToString(uncompressed),
                KairosR4Engine.hexEncode(compressed)
            );
        }

        public static String signLowS(String domain, byte[] payload, PrivateKey privateKey) throws Exception {
            byte[] input = domainPrefixedBytes(domain, payload);
            Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
            sig.initSign(privateKey);
            sig.update(input);
            byte[] raw = sig.sign();
            if (raw.length != 64) {
                throw new IllegalStateException("expected 64-byte P1363 P-256 signature");
            }
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(raw, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(raw, 32, 64));
            if (s.compareTo(P256_HALF_ORDER) > 0) {
                s = P256_ORDER.subtract(s);
            }
            byte[] normalized = new byte[64];
            System.arraycopy(toFixed32(r), 0, normalized, 0, 32);
            System.arraycopy(toFixed32(s), 0, normalized, 32, 32);
            return KairosR4Engine.hexEncode(normalized);
        }

        public static boolean verifyLowS(String domain, byte[] payload, String pubKeyB64u, String sigHex) {
            try {
                byte[] input = domainPrefixedBytes(domain, payload);
                byte[] sigBytes = hexDecode(sigHex);
                if (sigBytes.length != 64) {
                    return false;
                }
                BigInteger r = new BigInteger(1, Arrays.copyOfRange(sigBytes, 0, 32));
                BigInteger s = new BigInteger(1, Arrays.copyOfRange(sigBytes, 32, 64));
                if (r.signum() <= 0 || r.compareTo(P256_ORDER) >= 0) {
                    return false;
                }
                // Strict low-S enforcement: reject malleable high-S signatures (s > n/2)
                if (s.signum() <= 0 || s.compareTo(P256_HALF_ORDER) > 0) {
                    return false;
                }
                PublicKey pub = decodeUncompressedPublicKey(pubKeyB64u);
                Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
                verifier.initVerify(pub);
                verifier.update(input);
                return verifier.verify(sigBytes);
            } catch (Exception ex) {
                return false;
            }
        }

        /** Constructs the malleable high-S twin {@code (r, n - s)} for adversarial unit testing. */
        public static String makeMalleableHighS(String lowSHex) {
            byte[] sigBytes = hexDecode(lowSHex);
            if (sigBytes.length != 64) {
                throw new IllegalArgumentException("expected 64-byte P1363 hex signature");
            }
            BigInteger r = new BigInteger(1, Arrays.copyOfRange(sigBytes, 0, 32));
            BigInteger s = new BigInteger(1, Arrays.copyOfRange(sigBytes, 32, 64));
            BigInteger highS = P256_ORDER.subtract(s);
            byte[] out = new byte[64];
            System.arraycopy(toFixed32(r), 0, out, 0, 32);
            System.arraycopy(toFixed32(highS), 0, out, 32, 32);
            return KairosR4Engine.hexEncode(out);
        }

        private static byte[] domainPrefixedBytes(String domain, byte[] payload) {
            if (domain == null || domain.isEmpty() || domain.indexOf('\0') >= 0) {
                throw new IllegalArgumentException("domain must be non-empty and must not contain NUL");
            }
            byte[] dom = domain.getBytes(StandardCharsets.UTF_8);
            byte[] out = new byte[dom.length + 1 + payload.length];
            System.arraycopy(dom, 0, out, 0, dom.length);
            out[dom.length] = 0x00;
            System.arraycopy(payload, 0, out, dom.length + 1, payload.length);
            return out;
        }

        private static PublicKey decodeUncompressedPublicKey(String b64u) throws Exception {
            if (b64u == null || b64u.length() != 87 || b64u.indexOf('=') >= 0) {
                throw new IllegalArgumentException("expected canonical 87-char unpadded base64url P-256 public key");
            }
            byte[] raw = Base64.getUrlDecoder().decode(b64u);
            if (raw.length != 65 || raw[0] != 0x04) {
                throw new IllegalArgumentException("expected 65-byte uncompressed SEC1 P-256 public key");
            }
            if (!Base64.getUrlEncoder().withoutPadding().encodeToString(raw).equals(b64u)) {
                throw new IllegalArgumentException("non-canonical base64url encoding in P-256 public key");
            }
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(raw, 1, 33));
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(raw, 33, 65));
            KeyFactory kf = KeyFactory.getInstance("EC");
            return kf.generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256_SPEC));
        }

        private static byte[] encodeUncompressedPoint(ECPoint point) {
            byte[] out = new byte[65];
            out[0] = 0x04;
            System.arraycopy(toFixed32(point.getAffineX()), 0, out, 1, 32);
            System.arraycopy(toFixed32(point.getAffineY()), 0, out, 33, 32);
            return out;
        }

        private static byte[] encodeCompressedPoint(ECPoint point) {
            byte[] out = new byte[33];
            out[0] = point.getAffineY().testBit(0) ? (byte) 0x03 : (byte) 0x02;
            System.arraycopy(toFixed32(point.getAffineX()), 0, out, 1, 32);
            return out;
        }

        private static byte[] toFixed32(BigInteger val) {
            byte[] src = val.toByteArray();
            byte[] out = new byte[32];
            if (src.length == 32) {
                System.arraycopy(src, 0, out, 0, 32);
            } else if (src.length == 33 && src[0] == 0) {
                System.arraycopy(src, 1, out, 0, 32);
            } else if (src.length < 32) {
                System.arraycopy(src, 0, out, 32 - src.length, src.length);
            } else {
                throw new IllegalArgumentException("coordinate exceeds 32 bytes");
            }
            return out;
        }

        private static byte[] hexDecode(String hex) {
            if (hex == null || (hex.length() & 1) != 0) {
                throw new IllegalArgumentException("invalid hex string");
            }
            byte[] out = new byte[hex.length() / 2];
            for (int i = 0; i < out.length; i++) {
                int hi = asciiHex(hex.charAt(i * 2));
                int lo = asciiHex(hex.charAt(i * 2 + 1));
                if (hi < 0 || lo < 0) {
                    throw new IllegalArgumentException("non-hex character");
                }
                out[i] = (byte) ((hi << 4) | lo);
            }
            return out;
        }

        private static int asciiHex(char c) {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        }
    }

    // ------------------------------------------------------------------------
    // Hardened Zero-Dependency Strict RFC 8259 JSON Parser
    // ------------------------------------------------------------------------

    record JsonNumber(String raw, boolean isInteger) {}

    /**
     * Strict zero-dependency RFC 8259 recursive-descent JSON parser.
     *
     * <p>Rejects duplicate object keys at all nesting levels, enforces max depth {@value #MAX_JSON_DEPTH}
     * (including empty containers), validates exact 4-ASCII-hex Unicode escapes and UTF-16
     * surrogate pairs, forbids unescaped control characters {@code < 0x20}, and rejects trailing
     * tokens and malformed or oversized numeric literals.
     */
    public static final class StrictJsonParser {
        private final String s;
        private int p;

        public StrictJsonParser(String s) {
            if (s == null) {
                throw new IllegalArgumentException("JSON input must not be null");
            }
            this.s = s;
        }

        public Map<String, Object> parseRootObject() {
            skipWs();
            if (p >= s.length() || s.charAt(p) != '{') {
                throw new IllegalArgumentException("JSON request must be an object");
            }
            Map<String, Object> obj = readObject(1);
            skipWs();
            if (p != s.length()) {
                throw new IllegalArgumentException("Trailing bytes after JSON object");
            }
            return obj;
        }

        private void skipWs() {
            while (p < s.length()) {
                char c = s.charAt(p);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    p++;
                } else {
                    break;
                }
            }
        }

        private Object readValue(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalArgumentException("JSON nesting exceeds max depth");
            }
            skipWs();
            if (p >= s.length()) {
                throw new IllegalArgumentException("Unexpected EOF");
            }
            char c = s.charAt(p);
            return switch (c) {
                case '{' -> readObject(depth + 1);
                case '[' -> readArray(depth + 1);
                case '"' -> readString();
                case 't' -> { expect("true"); yield Boolean.TRUE; }
                case 'f' -> { expect("false"); yield Boolean.FALSE; }
                case 'n' -> { expect("null"); yield null; }
                default -> readNumber();
            };
        }

        private void expect(String lit) {
            if (!s.startsWith(lit, p)) {
                throw new IllegalArgumentException("Invalid JSON literal");
            }
            p += lit.length();
        }

        private Map<String, Object> readObject(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalArgumentException("JSON nesting exceeds max depth");
            }
            p++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (p < s.length() && s.charAt(p) == '}') {
                p++;
                return map;
            }
            while (true) {
                skipWs();
                if (p >= s.length() || s.charAt(p) != '"') {
                    throw new IllegalArgumentException("Expected object key string");
                }
                String key = readString();
                skipWs();
                if (p >= s.length() || s.charAt(p++) != ':') {
                    throw new IllegalArgumentException("Expected ':' after object key");
                }
                Object val = readValue(depth);
                if (map.containsKey(key)) {
                    throw new IllegalArgumentException("Duplicate JSON key rejected: " + key);
                }
                map.put(key, val);
                skipWs();
                if (p >= s.length()) {
                    throw new IllegalArgumentException("Unterminated JSON object");
                }
                char sep = s.charAt(p++);
                if (sep == '}') {
                    return map;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("Expected ',' or '}' in JSON object");
                }
            }
        }

        private List<Object> readArray(int depth) {
            if (depth > MAX_JSON_DEPTH) {
                throw new IllegalArgumentException("JSON nesting exceeds max depth");
            }
            p++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (p < s.length() && s.charAt(p) == ']') {
                p++;
                return list;
            }
            while (true) {
                list.add(readValue(depth));
                skipWs();
                if (p >= s.length()) {
                    throw new IllegalArgumentException("Unterminated JSON array");
                }
                char sep = s.charAt(p++);
                if (sep == ']') {
                    return list;
                }
                if (sep != ',') {
                    throw new IllegalArgumentException("Expected ',' or ']' in JSON array");
                }
            }
        }

        private static int asciiHexDigit(char h) {
            if (h >= '0' && h <= '9') return h - '0';
            if (h >= 'a' && h <= 'f') return h - 'a' + 10;
            if (h >= 'A' && h <= 'F') return h - 'A' + 10;
            return -1;
        }

        private char readUnicodeEscape() {
            if (p + 4 > s.length()) {
                throw new IllegalArgumentException("Truncated \\uXXXX escape");
            }
            int cp = 0;
            for (int i = 0; i < 4; i++) {
                int d = asciiHexDigit(s.charAt(p++));
                if (d < 0) {
                    throw new IllegalArgumentException("Non-hex character in \\uXXXX escape");
                }
                cp = (cp << 4) | d;
            }
            return (char) cp;
        }

        private String readString() {
            if (p >= s.length() || s.charAt(p++) != '"') {
                throw new IllegalArgumentException("Expected '\"'");
            }
            StringBuilder sb = new StringBuilder();
            while (p < s.length()) {
                char c = s.charAt(p++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c < 0x20) {
                    throw new IllegalArgumentException("Unescaped control character in JSON string");
                }
                if (c == '\\') {
                    if (p >= s.length()) {
                        throw new IllegalArgumentException("Unterminated escape sequence");
                    }
                    char esc = s.charAt(p++);
                    switch (esc) {
                        case '"', '\\', '/' -> sb.append(esc);
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'u' -> {
                            char u = readUnicodeEscape();
                            if (Character.isHighSurrogate(u)) {
                                if (p + 2 > s.length() || s.charAt(p) != '\\' || s.charAt(p + 1) != 'u') {
                                    throw new IllegalArgumentException("Unpaired UTF-16 high surrogate in JSON string");
                                }
                                p += 2;
                                char low = readUnicodeEscape();
                                if (!Character.isLowSurrogate(low)) {
                                    throw new IllegalArgumentException("Unpaired UTF-16 high surrogate in JSON string");
                                }
                                sb.append(u).append(low);
                            } else if (Character.isLowSurrogate(u)) {
                                throw new IllegalArgumentException("Unpaired UTF-16 low surrogate in JSON string");
                            } else {
                                sb.append(u);
                            }
                        }
                        default -> throw new IllegalArgumentException("Invalid JSON escape: \\" + esc);
                    }
                } else if (Character.isHighSurrogate(c)) {
                    if (p >= s.length() || !Character.isLowSurrogate(s.charAt(p))) {
                        throw new IllegalArgumentException("Unpaired UTF-16 high surrogate in JSON string");
                    }
                    sb.append(c).append(s.charAt(p++));
                } else if (Character.isLowSurrogate(c)) {
                    throw new IllegalArgumentException("Unpaired UTF-16 low surrogate in JSON string");
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private JsonNumber readNumber() {
            int start = p;
            boolean isInt = true;
            if (p < s.length() && s.charAt(p) == '-') {
                p++;
            }
            if (p >= s.length()) {
                throw new IllegalArgumentException("Invalid JSON number");
            }
            if (s.charAt(p) == '0') {
                p++;
                if (p < s.length() && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                    throw new IllegalArgumentException("Leading zeros forbidden in JSON number");
                }
            } else if (s.charAt(p) >= '1' && s.charAt(p) <= '9') {
                while (p < s.length() && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                    p++;
                }
            } else {
                throw new IllegalArgumentException("Invalid JSON number start");
            }
            if (p < s.length() && s.charAt(p) == '.') {
                isInt = false;
                p++;
                int fracStart = p;
                while (p < s.length() && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                    p++;
                }
                if (p == fracStart) {
                    throw new IllegalArgumentException("Missing fractional digits in JSON number");
                }
            }
            if (p < s.length() && (s.charAt(p) == 'e' || s.charAt(p) == 'E')) {
                isInt = false;
                p++;
                if (p < s.length() && (s.charAt(p) == '+' || s.charAt(p) == '-')) {
                    p++;
                }
                int expStart = p;
                while (p < s.length() && s.charAt(p) >= '0' && s.charAt(p) <= '9') {
                    p++;
                }
                if (p == expStart) {
                    throw new IllegalArgumentException("Missing exponent digits in JSON number");
                }
            }
            if (p - start > MAX_NUMBER_CHARS) {
                throw new IllegalArgumentException("JSON number token exceeds max length");
            }
            return new JsonNumber(s.substring(start, p), isInt);
        }
    }
}
