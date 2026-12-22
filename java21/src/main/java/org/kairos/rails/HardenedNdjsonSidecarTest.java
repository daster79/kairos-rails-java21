/*
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 Kairos Rails Contributors
 */
package org.kairos.rails;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Comprehensive 32-case zero-dependency JDK 21 functional & adversarial test suite for
 * {@link HardenedNdjsonSidecar}.
 *
 * <p>Exercises the strict RFC 8259 parser, 64 KiB bounded byte-level NDJSON line reader,
 * strict UTF-8 decoder, CRLF/EOF boundaries, SunEC NIST P-256 canonical low-S signing and
 * high-S malleability rejection, BFT quorum guards, bounded BigInteger demurrage, and full
 * Kairos R4 IPC dispatch.
 */
public final class HardenedNdjsonSidecarTest {
    private static int passed = 0;

    private HardenedNdjsonSidecarTest() {}

    public static void main(String[] args) throws Exception {
        HardenedNdjsonSidecar sidecar = new HardenedNdjsonSidecar();

        // --- 1. Protocol & Cryptography Happy/Adversarial Tests ---
        test("01_health_op_reports_jdk_and_sunec_keys", () -> {
            Map<String, Object> obj = parseJson(sidecar.dispatch("{\"op\":\"health\"}"));
            assertEq(Boolean.TRUE, obj.get("ok"), "health ok");
            assertTrue(String.valueOf(obj.get("runtime")).startsWith("JDK "), "runtime starts with JDK");
            assertEq("kairos-r4-mainnet", obj.get("room"), "default room");
            assertEq(87, String.valueOf(obj.get("public_key_b64u")).length(), "uncompressed P-256 b64u len=87");
            assertEq(66, String.valueOf(obj.get("public_key_compressed_hex")).length(), "compressed hex len=66");
        });

        test("02_p256_sign_and_verify_low_s_rejects_tampered_and_high_s", () -> {
            String domain = "kairos.rails.sidecar.v1";
            String payload = "deterministic-economic-security";
            Map<String, Object> signed = parseJson(sidecar.dispatch(
                "{\"op\":\"sign_low_s\",\"domain\":\"" + domain + "\",\"payload\":\"" + payload + "\"}"));
            assertEq(Boolean.TRUE, signed.get("ok"), "sign ok");
            String pub = String.valueOf(signed.get("public_key_b64u"));
            String sigHex = String.valueOf(signed.get("signature_hex"));
            assertEq(128, sigHex.length(), "64-byte P1363 hex signature");

            Map<String, Object> validResp = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"" + domain + "\",\"payload\":\"" + payload
                    + "\",\"public_key_b64u\":\"" + pub + "\",\"signature_hex\":\"" + sigHex + "\"}"));
            assertEq(Boolean.TRUE, validResp.get("valid"), "canonical low-S verified");

            Map<String, Object> tampered = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"" + domain + "\",\"payload\":\"tampered\""
                    + ",\"public_key_b64u\":\"" + pub + "\",\"signature_hex\":\"" + sigHex + "\"}"));
            assertEq(Boolean.FALSE, tampered.get("valid"), "tampered payload rejected");

            Map<String, Object> wrongDomain = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"wrong.domain\",\"payload\":\"" + payload
                    + "\",\"public_key_b64u\":\"" + pub + "\",\"signature_hex\":\"" + sigHex + "\"}"));
            assertEq(Boolean.FALSE, wrongDomain.get("valid"), "wrong domain rejected");

            String highS = HardenedNdjsonSidecar.P256LowS.makeMalleableHighS(sigHex);
            Map<String, Object> highSResp = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"" + domain + "\",\"payload\":\"" + payload
                    + "\",\"public_key_b64u\":\"" + pub + "\",\"signature_hex\":\"" + highS + "\"}"));
            assertEq(Boolean.FALSE, highSResp.get("valid"), "malleable high-S strictly rejected");
        });

        test("03_verify_low_s_rejects_malformed_key_and_sig_gracefully", () -> {
            assertThrows(() -> sidecar.dispatch("{\"op\":\"verify_low_s\",\"domain\":\"d\"}"),
                "missing fields rejected");
            Map<String, Object> bad = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"d\",\"payload\":\"p\","
                    + "\"public_key_b64u\":\"not-a-key\",\"signature_hex\":\"deadbeef\"}"));
            assertEq(Boolean.TRUE, bad.get("ok"), "malformed key/sig returns ok=true");
            assertEq(Boolean.FALSE, bad.get("valid"), "malformed key/sig returns valid=false");
        });

        test("04_validate_bft_quorum_happy_and_unsafe_bounds", () -> {
            Map<String, Object> ok = parseJson(sidecar.dispatch(
                "{\"op\":\"validate_bft\",\"fault_bound\":1,\"quorum\":3,\"governor_count\":4}"));
            assertEq(Boolean.TRUE, ok.get("ok"), "n=4 f=1 q=3 valid");
            assertEq(Boolean.TRUE, ok.get("bft_production_valid"), "bft_production_valid=true");

            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"validate_bft\",\"fault_bound\":1,\"quorum\":2,\"governor_count\":3}"),
                "n=3 f=1 violates n > 3f");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"validate_bft\",\"fault_bound\":0,\"quorum\":3,\"governor_count\":4}"),
                "f=0 for n>=4 violates production guard");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"validate_bft\",\"fault_bound\":-1,\"quorum\":3,\"governor_count\":4}"),
                "negative fault_bound rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"validate_bft\",\"fault_bound\":1,\"quorum\":3,\"governor_count\":1025}"),
                "governor_count > 1024 rejected");
        });

        test("05_audit_bucket_matches_golden_8147_and_rejects_pipe_injection", () -> {
            Map<String, Object> golden = parseJson(sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-deterministic-001\","
                    + "\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"epoch-2026-block-26581\"}"));
            assertEq(Boolean.TRUE, golden.get("ok"), "audit_bucket ok");
            assertEq("8147", ((HardenedNdjsonSidecar.JsonNumber) golden.get("bucket")).raw(), "bucket == 8147");
            assertEq(Boolean.FALSE, golden.get("should_audit"), "should_audit == false at 800 bps");

            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job|inject\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep\"}"),
                "pipe injection in job_id rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep|inject\"}"),
                "pipe injection in epoch_entropy rejected");
        });

        test("06_kairos_r4_ipc_workflow_invite_slash_debt_and_summary", () -> {
            HardenedNdjsonSidecar s = new HardenedNdjsonSidecar();
            Map<String, Object> inv = parseJson(s.dispatch(
                "{\"op\":\"invite_peer\",\"inviter_id\":\"peer-gamma-03\",\"invitee_id\":\"sleeper-ipc\",\"day\":20,\"stake_rep\":15}"));
            assertEq(Boolean.TRUE, inv.get("ok"), "invite ok");

            Map<String, Object> eff = parseJson(s.dispatch(
                "{\"op\":\"effective_bond_stake\",\"invitee_id\":\"sleeper-ipc\",\"current_day\":420}"));
            assertEq("3", ((HardenedNdjsonSidecar.JsonNumber) eff.get("effective_stake")).raw(), "20% residual floor == 3");

            Map<String, Object> slash = parseJson(s.dispatch(
                "{\"op\":\"resolve_job\",\"job_id\":\"ipc-cheat-1\",\"worker_id\":\"sleeper-ipc\",\"diverged\":true,\"current_day\":420}"));
            assertEq("WORKER_SLASHED", slash.get("verdict"), "WORKER_SLASHED");
            assertEq("100", ((HardenedNdjsonSidecar.JsonNumber) slash.get("debt_added")).raw(), "debt_added == 100");
            assertEq("3", ((HardenedNdjsonSidecar.JsonNumber) slash.get("bond_slashed")).raw(), "bond_slashed == 3");
            assertEq(Boolean.FALSE, slash.get("e1_eligible_after"), "E1 barred");

            Map<String, Object> sum = parseJson(s.dispatch("{\"op\":\"summary\"}"));
            assertEq("5", ((HardenedNdjsonSidecar.JsonNumber) sum.get("active_peers")).raw(), "5 active peers");
            assertEq("1", ((HardenedNdjsonSidecar.JsonNumber) sum.get("barred_debt_peers")).raw(), "1 barred peer");
        });

        test("07_apply_demurrage_64_digit_bigint_boundary_and_rejections", () -> {
            Map<String, Object> ok = parseJson(sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":600000,\"escrowed\":400000,\"demurrage_bps\":50}"));
            assertEq("5000", ((HardenedNdjsonSidecar.JsonNumber) ok.get("burned")).raw(), "burned == 5000");

            String digits64 = "9".repeat(HardenedNdjsonSidecar.MAX_BIGINT_DIGITS);
            Map<String, Object> maxOk = parseJson(sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":" + digits64 + ",\"escrowed\":0}"));
            assertEq(Boolean.TRUE, maxOk.get("ok"), "64-digit BigInteger accepted");

            String digits65 = "9".repeat(HardenedNdjsonSidecar.MAX_BIGINT_DIGITS + 1);
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":" + digits65 + ",\"escrowed\":0}"),
                "65-digit BigInteger rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":-1,\"escrowed\":0}"),
                "negative liquid rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":1e5,\"escrowed\":0}"),
                "scientific notation rejected for BigInt");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":100.0,\"escrowed\":0}"),
                "float rejected for BigInt");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":\"100\",\"escrowed\":0}"),
                "string rejected for BigInt");
        });

        test("08_unsupported_op_escapes_control_chars_single_line", () -> {
            String resp = sidecar.dispatch("{\"op\":\"bad\\\"op\\n\\r\\u0000\"}");
            assertTrue(!resp.contains("\n") && !resp.contains("\r") && !resp.contains("\0"),
                "error response strictly single-line");
            Map<String, Object> obj = parseJson(resp);
            assertEq(Boolean.FALSE, obj.get("ok"), "ok=false");
            assertTrue(String.valueOf(obj.get("error")).startsWith("unsupported op: "), "error prefix");
        });

        test("09_opt_finite_non_neg_double_rejects_inf_nan_and_negative", () -> {
            Map<String, Object> mOk = parseJson("{\"rtol\":1e-3,\"z\":-0.0}");
            assertEq(0.001, HardenedNdjsonSidecar.optFiniteNonNegDouble(mOk, "rtol", 0.0), "scientific float");
            assertEq(0.0, HardenedNdjsonSidecar.optFiniteNonNegDouble(mOk, "z", 1.0), "-0.0 normalized to +0.0");

            Map<String, Object> mNeg = parseJson("{\"rtol\":-0.001}");
            assertThrows(() -> HardenedNdjsonSidecar.optFiniteNonNegDouble(mNeg, "rtol", 0.0), "negative double rejected");

            Map<String, Object> mInf = parseJson("{\"rtol\":1e309}");
            assertThrows(() -> HardenedNdjsonSidecar.optFiniteNonNegDouble(mInf, "rtol", 0.0), "1e309 Infinity rejected");

            assertThrows(() -> parseJson("{\"rtol\":NaN}"), "NaN literal rejected");
            assertThrows(() -> parseJson("{\"rtol\":Infinity}"), "Infinity literal rejected");
            assertThrows(() -> parseJson("{\"rtol\":-Infinity}"), "-Infinity literal rejected");
        });

        // --- 2. Strict RFC 8259 JSON Parser Adversarial Tests ---
        test("10_unicode_valid_surrogate_pair_and_escaped_nul", () -> {
            Map<String, Object> parsed = parseJson("{\"op\":\"health\",\"emoji\":\"\\uD83D\\uDE00\",\"nul\":\"a\\u0000b\"}");
            assertEq("\uD83D\uDE00", parsed.get("emoji"), "escaped surrogate pair decoded");
            assertEq("a\0b", parsed.get("nul"), "escaped NUL decoded");

            Map<String, Object> literal = parseJson("{\"op\":\"health\",\"emoji\":\"\uD83D\uDE00\"}");
            assertEq("\uD83D\uDE00", literal.get("emoji"), "literal surrogate pair accepted");
        });

        test("11_unicode_rejects_unpaired_surrogates_and_non_ascii_hex", () -> {
            assertThrows(() -> parseJson("{\"a\":\"\\uD800\"}"), "lone high surrogate at EOF");
            assertThrows(() -> parseJson("{\"a\":\"\\uD800x\"}"), "lone high surrogate + ASCII");
            assertThrows(() -> parseJson("{\"a\":\"\\uD800\\u0041\"}"), "high surrogate + BMP");
            assertThrows(() -> parseJson("{\"a\":\"\\uD800\\uD800\"}"), "high + high surrogate");
            assertThrows(() -> parseJson("{\"a\":\"\\uDC00\"}"), "lone low surrogate DC00");
            assertThrows(() -> parseJson("{\"a\":\"\\uDFFF\"}"), "lone low surrogate DFFF");
            assertThrows(() -> parseJson("{\"a\":\"" + '\uD800' + "\"}"), "literal lone high surrogate");
            assertThrows(() -> parseJson("{\"a\":\"" + '\uDC00' + "\"}"), "literal lone low surrogate");
            assertThrows(() -> parseJson("{\"a\":\"\\u\uFF10\uFF10\uFF14\uFF11\"}"), "fullwidth digits rejected");
            assertThrows(() -> parseJson("{\"a\":\"\\u\u0660\u0660\u0664\u0661\"}"), "Arabic-Indic digits rejected");
            assertThrows(() -> parseJson("{\"a\":\"\\u004\uFF21\"}"), "fullwidth hex A rejected");
            assertThrows(() -> parseJson("{\"a\":\"\\u123\"}"), "truncated \\u123 rejected");
            assertThrows(() -> parseJson("{\"a\":\"\\u123g\"}"), "non-hex g rejected");
            assertThrows(() -> parseJson("{\"a\":\"\\x41\"}"), "invalid \\x escape rejected");
        });

        test("12_rejects_unescaped_control_chars_in_strings", () -> {
            assertThrows(() -> parseJson("{\"a\":\"hello\0world\"}"), "raw NUL rejected");
            assertThrows(() -> parseJson("{\"a\":\"hello\tworld\"}"), "raw TAB rejected");
            assertThrows(() -> parseJson("{\"a\":\"hello\nworld\"}"), "raw LF rejected");
            assertThrows(() -> parseJson("{\"a\":\"hello\rworld\"}"), "raw CR rejected");
            assertThrows(() -> parseJson("{\"a\":\"hello\u001Fworld\"}"), "raw 0x1F rejected");
        });

        test("13_json_nesting_depth_16_vs_17_including_empty_containers", () -> {
            String depth16Scalar = buildNestedObjects(HardenedNdjsonSidecar.MAX_JSON_DEPTH, "1");
            assertTrue(parseJson(depth16Scalar).containsKey("op"), "depth 16 scalar accepted");

            String depth16Empty = buildNestedObjects(HardenedNdjsonSidecar.MAX_JSON_DEPTH, "");
            assertTrue(parseJson(depth16Empty).containsKey("op"), "depth 16 empty object accepted");

            String depth17Scalar = buildNestedObjects(HardenedNdjsonSidecar.MAX_JSON_DEPTH + 1, "1");
            assertThrows(() -> parseJson(depth17Scalar), "depth 17 scalar rejected");

            String depth17Empty = buildNestedObjects(HardenedNdjsonSidecar.MAX_JSON_DEPTH + 1, "");
            assertThrows(() -> parseJson(depth17Empty), "depth 17 empty object rejected");

            String depth17EmptyArray = "{\"op\":\"health\",\"a\":"
                + "[".repeat(HardenedNdjsonSidecar.MAX_JSON_DEPTH) + "]".repeat(HardenedNdjsonSidecar.MAX_JSON_DEPTH) + "}";
            assertThrows(() -> parseJson(depth17EmptyArray), "depth 17 empty array rejected");

            String depth16Array = "{\"op\":\"health\",\"a\":"
                + "[".repeat(HardenedNdjsonSidecar.MAX_JSON_DEPTH - 1) + "]".repeat(HardenedNdjsonSidecar.MAX_JSON_DEPTH - 1) + "}";
            assertTrue(parseJson(depth16Array).containsKey("a"), "depth 16 nested array accepted");
        });

        test("14_duplicate_keys_top_level_nested_array_unicode_and_null", () -> {
            assertThrows(() -> parseJson("{\"op\":\"health\",\"op\":\"summary\"}"),
                "top-level duplicate key rejected");
            assertThrows(() -> parseJson("{\"op\":\"health\",\"\\u006fp\":\"summary\"}"),
                "unicode-escaped duplicate key rejected");
            assertThrows(() -> parseJson("{\"op\":\"health\",\"x\":null,\"x\":1}"),
                "duplicate key after null rejected");
            assertThrows(() -> parseJson("{\"op\":\"health\",\"m\":{\"a\":1,\"b\":{\"k\":1,\"k\":2}}}"),
                "deeply nested duplicate key rejected");
            assertThrows(() -> parseJson("{\"op\":\"health\",\"arr\":[1,{\"z\":true,\"z\":false}]}"),
                "duplicate key inside array object rejected");
        });

        test("15_malformed_json_syntax_and_numbers", () -> {
            String[] badInputs = {
                "", "   ", "[]", "\"str\"", "123", "true", "null",
                "{\"op\":\"health\"} trailing",
                "{\"op\":\"health\"}{\"op\":\"health\"}",
                "{\"op\":\"health\",}",
                "{\"op\":\"health\",\"a\":[1,]}",
                "{op:\"health\"}",
                "{\"op\":\"health\" \"x\":1}",
                "{\"op\":\"health\",\"n\":01}",
                "{\"op\":\"health\",\"n\":-01}",
                "{\"op\":\"health\",\"n\":+1}",
                "{\"op\":\"health\",\"n\":.5}",
                "{\"op\":\"health\",\"n\":1.}",
                "{\"op\":\"health\",\"n\":-}",
                "{\"op\":\"health\",\"n\":1e}",
                "{\"op\":\"health\",\"n\":1e+}",
                "{\"op\":\"health\",\"n\":1E-}",
                "{\"op\":\"health\",\"n\":123abc}",
                "{\"op\":\"health\",\"b\":truefalse}",
                "{\"op\":\"health\",\"n\":1" + "0".repeat(HardenedNdjsonSidecar.MAX_NUMBER_CHARS + 10) + "}"
            };
            for (String bad : badInputs) {
                assertThrows(() -> parseJson(bad), "malformed JSON rejected: " + preview(bad));
            }
        });

        test("16_nested_object_cannot_hijack_top_level_op", () -> {
            assertThrows(() -> sidecar.dispatch("{\"meta\":{\"op\":\"health\"}}"),
                "nested op does not satisfy top-level op");
        });

        test("17_json_short_escapes_and_rfc8259_whitespace", () -> {
            Map<String, Object> parsed = parseJson(
                " \t\r\n{\n\t\"op\" : \"health\" , \"s\" : \"\\\"\\\\\\/\\b\\f\\n\\r\\t\" , \"b\" : [ true , false , null ] }\r\n ");
            assertEq("health", parsed.get("op"), "RFC whitespace accepted");
            assertEq("\"\\/\b\f\n\r\t", parsed.get("s"), "all RFC short escapes decoded");
        });

        // --- 3. Bounded 64 KiB NDJSON Line Reader & serve() Recovery Tests ---
        test("18_max_line_bytes_exact_65536_vs_65537_lf_and_crlf", () -> {
            String exact65536 = makeExactByteHealthRequest(HardenedNdjsonSidecar.MAX_LINE_BYTES);
            assertEq(HardenedNdjsonSidecar.MAX_LINE_BYTES,
                exact65536.getBytes(StandardCharsets.UTF_8).length, "exact 65536 bytes");

            HardenedNdjsonSidecar.LineReadResult rLf = HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((exact65536 + "\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES);
            assertEq(false, rLf.tooLong(), "65536 LF accepted");
            assertEq(exact65536, rLf.line(), "65536 LF content intact");
            assertEq(Boolean.TRUE, parseJson(sidecar.dispatch(rLf.line())).get("ok"), "65536 LF dispatches ok");

            HardenedNdjsonSidecar.LineReadResult rCrlf = HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((exact65536 + "\r\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES);
            assertEq(false, rCrlf.tooLong(), "65536 CRLF accepted");
            assertEq(exact65536, rCrlf.line(), "65536 CRLF content intact");

            String over65537 = makeExactByteHealthRequest(HardenedNdjsonSidecar.MAX_LINE_BYTES + 1);
            assertEq(true, HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((over65537 + "\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES).tooLong(), "65537 LF rejected");
            assertEq(true, HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((over65537 + "\r\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES).tooLong(), "65537 CRLF rejected");
            assertEq(true, HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((exact65536 + "\rx\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES).tooLong(), "65536 + CR + x rejected");
            assertEq(true, HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((exact65536 + "\r").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES).tooLong(), "65536 + CR + EOF rejected");
        });

        test("19_multibyte_utf8_exact_65536_vs_65537_boundary", () -> {
            String prefix = "{\"op\":\"health\",\"e\":\"";
            String suffix = "\"}";
            int rem = HardenedNdjsonSidecar.MAX_LINE_BYTES - prefix.length() - suffix.length();
            int emojis = rem / 4;
            int tailAscii = rem % 4;
            String exact = prefix + "\uD83D\uDE00".repeat(emojis) + "a".repeat(tailAscii) + suffix;
            assertEq(HardenedNdjsonSidecar.MAX_LINE_BYTES, exact.getBytes(StandardCharsets.UTF_8).length, "exact 65536 UTF-8");
            HardenedNdjsonSidecar.LineReadResult ok = HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((exact + "\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES);
            assertEq(false, ok.tooLong(), "65536 multibyte UTF-8 accepted");
            assertEq(false, ok.invalidUtf8(), "valid UTF-8");
            assertEq(Boolean.TRUE, parseJson(sidecar.dispatch(ok.line())).get("ok"), "multibyte dispatches ok");

            String over = prefix + "\uD83D\uDE00".repeat(emojis) + "a".repeat(tailAscii + 1) + suffix;
            HardenedNdjsonSidecar.LineReadResult bad = HardenedNdjsonSidecar.readBoundedLine(
                new ByteArrayInputStream((over + "\n").getBytes(StandardCharsets.UTF_8)),
                HardenedNdjsonSidecar.MAX_LINE_BYTES);
            assertEq(true, bad.tooLong(), "65537 multibyte UTF-8 rejected");
        });

        test("20_serve_empty_stdin_produces_zero_bytes", () -> {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            sidecar.serve(new ByteArrayInputStream(new byte[0]), out);
            assertEq(0, out.size(), "empty stdin emits zero bytes");
        });

        test("21_serve_crlf_blank_lines_and_eof_without_newline", () -> {
            String input = "\r\n   \r\n{\"op\":\"health\"}\r\n\n{\"op\":\"validate_bft\",\"fault_bound\":1,\"quorum\":3,\"governor_count\":4}";
            List<String> lines = runServeLines(sidecar, input.getBytes(StandardCharsets.UTF_8));
            assertEq(2, lines.size(), "2 replies emitted");
            assertEq(Boolean.TRUE, parseJson(lines.get(0)).get("ok"), "CRLF reply ok");
            assertEq(Boolean.TRUE, parseJson(lines.get(1)).get("ok"), "EOF-terminated reply ok");
        });

        test("22_serve_oversized_line_at_eof_emits_error_and_midstream_recovers", () -> {
            String over65537 = makeExactByteHealthRequest(HardenedNdjsonSidecar.MAX_LINE_BYTES + 1);
            List<String> eofLines = runServeLines(sidecar, over65537.getBytes(StandardCharsets.UTF_8));
            assertEq(1, eofLines.size(), "oversized line at EOF emits 1 error line");
            Map<String, Object> errObj = parseJson(eofLines.get(0));
            assertEq(Boolean.FALSE, errObj.get("ok"), "EOF overflow ok=false");
            assertTrue(String.valueOf(errObj.get("error")).contains("64 KiB"), "64 KiB error message");

            String multi = over65537 + "\n{\"op\":\"health\"}\n";
            List<String> multiLines = runServeLines(sidecar, multi.getBytes(StandardCharsets.UTF_8));
            assertEq(2, multiLines.size(), "error + recovery emitted");
            assertEq(Boolean.FALSE, parseJson(multiLines.get(0)).get("ok"), "first line overflow error");
            assertEq(Boolean.TRUE, parseJson(multiLines.get(1)).get("ok"), "second line recovers cleanly");
        });

        test("23_serve_rejects_invalid_overlong_cesu8_utf8_and_recovers", () -> {
            ByteArrayOutputStream inBuf = new ByteArrayOutputStream();
            inBuf.write(new byte[] {'{', '"', 'o', 'p', '"', ':', '"', (byte) 0xFF, '"', '}', '\n'});
            inBuf.write(new byte[] {'{', '"', 'o', 'p', '"', ':', '"', (byte) 0xC0, (byte) 0xAF, '"', '}', '\n'});
            inBuf.write(new byte[] {'{', '"', 'o', 'p', '"', ':', '"', (byte) 0xED, (byte) 0xA0, (byte) 0x80, '"', '}', '\n'});
            inBuf.write("{\"op\":\"health\"}\n".getBytes(StandardCharsets.UTF_8));

            List<String> lines = runServeLines(sidecar, inBuf.toByteArray());
            assertEq(4, lines.size(), "4 replies emitted");
            for (int i = 0; i < 3; i++) {
                Map<String, Object> err = parseJson(lines.get(i));
                assertEq(Boolean.FALSE, err.get("ok"), "invalid UTF-8 line " + i + " rejected");
                assertTrue(String.valueOf(err.get("error")).contains("UTF-8"), "UTF-8 error message");
            }
            assertEq(Boolean.TRUE, parseJson(lines.get(3)).get("ok"), "clean recovery after invalid UTF-8");
        });

        test("24_serve_invalid_json_returns_error_and_recovers", () -> {
            String stream = "{bad json\n{\"op\":\"health\",\"op\":\"health\"}\n{\"op\":\"health\"}\n";
            List<String> lines = runServeLines(sidecar, stream.getBytes(StandardCharsets.UTF_8));
            assertEq(3, lines.size(), "3 replies");
            assertEq(Boolean.FALSE, parseJson(lines.get(0)).get("ok"), "syntax error");
            assertEq(Boolean.FALSE, parseJson(lines.get(1)).get("ok"), "duplicate key error");
            assertEq(Boolean.TRUE, parseJson(lines.get(2)).get("ok"), "recovery ok");
        });

        test("25_serve_backdated_slash_returns_error_without_mutating_state", () -> {
            HardenedNdjsonSidecar s = new HardenedNdjsonSidecar();
            String stream = "{\"op\":\"invite_peer\",\"inviter_id\":\"peer-gamma-03\",\"invitee_id\":\"sl-bd\",\"day\":20,\"stake_rep\":15}\n"
                + "{\"op\":\"resolve_job\",\"job_id\":\"bd-1\",\"worker_id\":\"sl-bd\",\"diverged\":true,\"current_day\":19}\n"
                + "{\"op\":\"resolve_job\",\"job_id\":\"bd-1\",\"worker_id\":\"sl-bd\",\"diverged\":true,\"current_day\":420}\n";
            List<String> lines = runServeLines(s, stream.getBytes(StandardCharsets.UTF_8));
            assertEq(3, lines.size(), "3 lines");
            assertEq(Boolean.TRUE, parseJson(lines.get(0)).get("ok"), "invite ok");
            assertEq(Boolean.FALSE, parseJson(lines.get(1)).get("ok"), "backdated day=19 rejected");
            Map<String, Object> validSlash = parseJson(lines.get(2));
            assertEq(Boolean.TRUE, validSlash.get("ok"), "same job_id accepted at day=420 because backdate was atomic");
            assertEq("3", ((HardenedNdjsonSidecar.JsonNumber) validSlash.get("bond_slashed")).raw(), "bond slashed == 3");
        });

        test("26_register_founder_and_long_overflow_rejected", () -> {
            HardenedNdjsonSidecar s = new HardenedNdjsonSidecar();
            Map<String, Object> ok = parseJson(s.dispatch(
                "{\"op\":\"register_founder\",\"peer_id\":\"founder-omega\",\"day\":0,\"initial_rep\":300}"));
            assertEq(Boolean.TRUE, ok.get("ok"), "register_founder ok");
            assertThrows(() -> s.dispatch(
                "{\"op\":\"register_founder\",\"peer_id\":\"founder-ovf\",\"day\":0,\"initial_rep\":9223372036854775808}"),
                "int64 overflow rejected");
        });

        test("27_nul_c0_bypass_and_utf8_byte_length_rejected", () -> {
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"\\u0000job-1\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep\"}"),
                "leading NUL job_id rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\\u0000\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep\"}"),
                "trailing NUL job_id rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"\\u0000job-deterministic-001\\u0000\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"epoch-2026-block-26581\"}"),
                "wrapped NUL job_id rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\",\"worker_id\":\"\\u0001peer-alpha-01\",\"epoch_entropy\":\"ep\"}"),
                "leading C0 0x01 worker_id does not alias peer-alpha-01");

            String emoji32 = "\uD83D\uDE00".repeat(32); // 128 UTF-8 bytes
            String emoji33 = "\uD83D\uDE00".repeat(33); // 132 UTF-8 bytes
            Map<String, Object> okUtf8 = parseJson(sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"" + emoji32 + "\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep\"}"));
            assertEq(Boolean.TRUE, okUtf8.get("ok"), "128 UTF-8 byte emoji job_id accepted");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"" + emoji33 + "\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"ep\"}"),
                "132 UTF-8 byte emoji job_id rejected");
        });

        test("28_empty_payload_and_empty_epoch_entropy_supported_while_missing_or_null_rejected", () -> {
            Map<String, Object> signed = parseJson(sidecar.dispatch(
                "{\"op\":\"sign_low_s\",\"domain\":\"kairos.empty.test\",\"payload\":\"\"}"));
            assertEq(Boolean.TRUE, signed.get("ok"), "sign_low_s empty payload ok");
            Map<String, Object> verified = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"kairos.empty.test\",\"payload\":\"\","
                    + "\"public_key_b64u\":\"" + signed.get("public_key_b64u")
                    + "\",\"signature_hex\":\"" + signed.get("signature_hex") + "\"}"));
            assertEq(Boolean.TRUE, verified.get("valid"), "verify_low_s empty payload valid");

            assertThrows(() -> sidecar.dispatch("{\"op\":\"sign_low_s\",\"domain\":\"d\"}"),
                "missing payload rejected");
            assertThrows(() -> sidecar.dispatch("{\"op\":\"sign_low_s\",\"domain\":\"d\",\"payload\":null}"),
                "null payload rejected");
            assertThrows(() -> sidecar.dispatch("{\"op\":\"sign_low_s\",\"domain\":\"d\",\"payload\":123}"),
                "non-string payload rejected");

            Map<String, Object> emptyEp = parseJson(sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":\"\"}"));
            assertEq(Boolean.TRUE, emptyEp.get("ok"), "audit_bucket empty epoch_entropy ok");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\",\"worker_id\":\"peer-alpha-01\"}"),
                "missing epoch_entropy rejected");
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"audit_bucket\",\"job_id\":\"job-1\",\"worker_id\":\"peer-alpha-01\",\"epoch_entropy\":null}"),
                "null epoch_entropy rejected");
        });

        test("29_effective_bond_stake_validation_and_chronological_backdate_guards", () -> {
            HardenedNdjsonSidecar s = new HardenedNdjsonSidecar();
            assertThrows(() -> s.dispatch(
                "{\"op\":\"effective_bond_stake\",\"invitee_id\":\"bad|id\",\"current_day\":10}"),
                "pipe in effective_bond_stake rejected");
            assertThrows(() -> s.dispatch(
                "{\"op\":\"effective_bond_stake\",\"invitee_id\":\"\\u0000id\",\"current_day\":10}"),
                "NUL in effective_bond_stake rejected");
            assertThrows(() -> s.dispatch(
                "{\"op\":\"effective_bond_stake\",\"invitee_id\":\"unknown-peer\",\"current_day\":-1}"),
                "negative current_day in effective_bond_stake rejected for unknown peer");

            parseJson(s.dispatch("{\"op\":\"register_founder\",\"peer_id\":\"f-late\",\"day\":50,\"initial_rep\":300}"));
            assertThrows(() -> s.dispatch(
                "{\"op\":\"invite_peer\",\"inviter_id\":\"f-late\",\"invitee_id\":\"c-early\",\"day\":49,\"stake_rep\":20}"),
                "invite before inviter.joinedDay rejected");
            assertThrows(() -> s.dispatch(
                "{\"op\":\"resolve_job\",\"job_id\":\"j-early\",\"worker_id\":\"f-late\",\"diverged\":false,\"current_day\":49}"),
                "founder job before joinedDay rejected");
        });

        test("30_non_rfc8259_blank_lines_rejected_and_strict_lf_output", () -> {
            String stream = "\u000B\n\u000C\n\u3000\n{\"op\":\"health\"}\n";
            ByteArrayOutputStream rawOut = new ByteArrayOutputStream();
            sidecar.serve(new ByteArrayInputStream(stream.getBytes(StandardCharsets.UTF_8)), rawOut);
            byte[] bytes = rawOut.toByteArray();
            for (byte b : bytes) {
                assertTrue(b != '\r', "strict NDJSON output must never emit CR");
            }
            String text = new String(bytes, StandardCharsets.UTF_8);
            assertTrue(text.endsWith("\n"), "output ends with LF");
            String[] lines = text.split("\n");
            assertEq(4, lines.length, "3 non-RFC blank lines emit errors + 1 health reply");
            assertEq(Boolean.FALSE, parseJson(lines[0]).get("ok"), "VT 0x0B line rejected");
            assertEq(Boolean.FALSE, parseJson(lines[1]).get("ok"), "FF 0x0C line rejected");
            assertEq(Boolean.FALSE, parseJson(lines[2]).get("ok"), "ideographic space U+3000 line rejected");
            assertEq(Boolean.TRUE, parseJson(lines[3]).get("ok"), "subsequent health recovers");
        });

        test("31_explicit_null_in_optional_fields_and_strict_unpadded_b64u_pubkey", () -> {
            assertThrows(() -> sidecar.dispatch(
                "{\"op\":\"apply_demurrage\",\"liquid\":1000,\"escrowed\":0,\"demurrage_bps\":null}"),
                "explicit null demurrage_bps rejected");
            Map<String, Object> mNull = parseJson("{\"rtol\":null}");
            assertThrows(() -> HardenedNdjsonSidecar.optFiniteNonNegDouble(mNull, "rtol", 0.0),
                "explicit null in optFiniteNonNegDouble rejected");

            Map<String, Object> signed = parseJson(sidecar.dispatch(
                "{\"op\":\"sign_low_s\",\"domain\":\"kairos.b64u\",\"payload\":\"test\"}"));
            String pub = String.valueOf(signed.get("public_key_b64u"));
            String sigHex = String.valueOf(signed.get("signature_hex"));

            Map<String, Object> padded = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"kairos.b64u\",\"payload\":\"test\","
                    + "\"public_key_b64u\":\"" + pub + "=\",\"signature_hex\":\"" + sigHex + "\"}"));
            assertEq(Boolean.FALSE, padded.get("valid"), "padded base64url public key rejected");

            // Flip unused trailing bit in 87th base64url char (non-canonical encoding of same 65 bytes)
            String b64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
            char last = pub.charAt(86);
            int idx = b64Alphabet.indexOf(last);
            char nonCanonicalLast = b64Alphabet.charAt(idx ^ 1);
            String nonCanonicalPub = pub.substring(0, 86) + nonCanonicalLast;
            Map<String, Object> nonCanon = parseJson(sidecar.dispatch(
                "{\"op\":\"verify_low_s\",\"domain\":\"kairos.b64u\",\"payload\":\"test\","
                    + "\"public_key_b64u\":\"" + nonCanonicalPub + "\",\"signature_hex\":\"" + sigHex + "\"}"));
            assertEq(Boolean.FALSE, nonCanon.get("valid"), "non-canonical trailing-bit base64url public key rejected");
        });

        test("32_max_peers_cap_enforced_preventing_oom", () -> {
            KairosR4Engine.AdaptiveAuditEngine capped = new KairosR4Engine.AdaptiveAuditEngine("kairos-cap", "kairos-cap-gen");
            capped.registerFounder("f-0", 0L, 1_000_000L);
            for (int i = 1; i < HardenedNdjsonSidecar.MAX_PEERS; i++) {
                capped.registerFounder("f-" + i, 0L, 100L);
            }
            assertEq(HardenedNdjsonSidecar.MAX_PEERS, capped.peerCount(), "engine filled to exact MAX_PEERS");
            HardenedNdjsonSidecar s = new HardenedNdjsonSidecar(capped);
            assertThrows(() -> s.dispatch(
                "{\"op\":\"register_founder\",\"peer_id\":\"f-overflow\",\"day\":0,\"initial_rep\":100}"),
                "register_founder rejected at MAX_PEERS");
            assertThrows(() -> s.dispatch(
                "{\"op\":\"invite_peer\",\"inviter_id\":\"f-0\",\"invitee_id\":\"i-overflow\",\"day\":1,\"stake_rep\":10}"),
                "invite_peer rejected at MAX_PEERS");
        });

        System.out.println("KAIROS_HARDENED_SIDECAR_TESTS=PASS passed=" + passed);
    }

    @FunctionalInterface
    private interface TestBody {
        void run() throws Exception;
    }

    private static void test(String name, TestBody body) throws Exception {
        try {
            body.run();
            passed++;
        } catch (AssertionError | Exception ex) {
            throw new AssertionError("Test failed [" + name + "]: " + ex.getMessage(), ex);
        }
    }

    private static Map<String, Object> parseJson(String json) {
        return new HardenedNdjsonSidecar.StrictJsonParser(json).parseRootObject();
    }

    private static List<String> runServeLines(HardenedNdjsonSidecar sidecar, byte[] input) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        sidecar.serve(new ByteArrayInputStream(input), out);
        String text = out.toString(StandardCharsets.UTF_8);
        List<String> result = new ArrayList<>();
        if (text.isEmpty()) {
            return result;
        }
        for (String line : text.split("\n", -1)) {
            if (!line.isEmpty()) {
                result.add(line.endsWith("\r") ? line.substring(0, line.length() - 1) : line);
            }
        }
        return result;
    }

    private static String buildNestedObjects(int depth, String innerVal) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"op\":\"health\"");
        for (int i = 1; i < depth; i++) {
            sb.append(i == 1 ? ",\"d\":{" : "\"d\":{");
        }
        if (!innerVal.isEmpty()) {
            sb.append(depth == 1 ? ",\"v\":" : "\"v\":").append(innerVal);
        }
        for (int i = 1; i < depth; i++) {
            sb.append('}');
        }
        sb.append('}');
        return sb.toString();
    }

    private static String makeExactByteHealthRequest(int targetBytes) {
        String prefix = "{\"op\":\"health\",\"pad\":\"";
        String suffix = "\"}";
        int padLen = targetBytes - prefix.length() - suffix.length();
        assertTrue(padLen >= 0, "targetBytes too small");
        return prefix + "a".repeat(padLen) + suffix;
    }

    private static String preview(String s) {
        return s.length() <= 48 ? s : s.substring(0, 48) + "...";
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + msg);
        }
    }

    private static void assertEq(Object expected, Object actual, String msg) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError("Assertion failed (" + msg + "): expected=" + expected + ", actual=" + actual);
        }
    }

    private static void assertThrows(TestBody body, String msg) {
        try {
            body.run();
        } catch (IllegalArgumentException | IllegalStateException ex) {
            return;
        } catch (Exception ex) {
            throw new AssertionError("Unexpected exception type (" + msg + "): " + ex, ex);
        }
        throw new AssertionError("Expected IllegalArgumentException/IllegalStateException but succeeded: " + msg);
    }
}
