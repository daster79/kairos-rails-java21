# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Contributors
"""Comprehensive unittest suite for Kairos Rails R4 (Python 3)."""

from __future__ import annotations

import hashlib
import unittest

from emit_conformance import build_canonical_conformance_json
from kairos_r4 import (
    AdaptiveAuditEngine,
    AuditVerdict,
    BPS_DENOMINATOR,
    DEFAULT_RESIDUAL_BOND_BPS,
    EngineConfig,
    INT64_MAX,
    InviteBondSnapshot,
    MAX_JOB_ID_LEN,
    MAX_RESOLVED_JOBS,
    MAX_TREE_FLAG_DEPTH,
    StakedProbationTree,
    SybilInvariantDemurrage,
    apply_flat_sybil_invariant_demurrage,
    apply_flat_sybil_invariant_demurrage_bigint,
    compute_audit_bucket,
    create_default_r4_audit_engine,
    effective_stake_with_residual_floor,
    sat_add_i64,
    sha256_domain_hex,
    trim_ascii_whitespace,
)


class KairosR4ConformanceTests(unittest.TestCase):
    def test_01_fips_180_4_sha256_and_domain_hash(self) -> None:
        self.assertEqual(
            hashlib.sha256(b"").hexdigest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            hashlib.sha256(b"abc").hexdigest(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        self.assertEqual(
            hashlib.sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hexdigest(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        )
        self.assertEqual(sha256_domain_hex("domain", ""), sha256_domain_hex("domain", b""))
        with self.assertRaisesRegex(ValueError, "non-empty"):
            sha256_domain_hex("", "abc")
        with self.assertRaisesRegex(ValueError, "NUL"):
            sha256_domain_hex("bad\x00domain", "abc")

        expected_lineage = sha256_domain_hex("kairos-founder-lineage-v2", "kairos-r4-mainnet|peer-alpha-01")
        self.assertEqual(
            expected_lineage,
            "cea95e4972e6084acf69912e7a1c3b4f6e56085098959c6098b654bad110b07c",
        )
        self.assertEqual(expected_lineage[:16], "cea95e4972e6084a")

    def test_02_sleeper_cell_persistent_debt_and_debt_first_recovery(self) -> None:
        eng = create_default_r4_audit_engine()
        eng.invite_peer("peer-gamma-03", "sleeper-cell-05", 20, 15)

        before = eng.get_peer("sleeper-cell-05")
        self.assertIsNotNone(before)
        assert before is not None
        self.assertEqual(before.reputation, 20)
        self.assertEqual(before.reputation_debt, 0)
        self.assertTrue(before.e1_dispatch_eligible)
        self.assertEqual(before.current_audit_rate_bps, 3_500)

        # Atomic backdate rejection for both divergent and clean settlements
        with self.assertRaisesRegex(ValueError, r"bond\.created_day"):
            eng.resolve_audited_job("job-backdate", "sleeper-cell-05", True, 19)
        with self.assertRaisesRegex(ValueError, r"bond\.created_day"):
            eng.resolve_audited_job("job-backdate-clean", "sleeper-cell-05", False, 19)
        self.assertEqual(eng.get_peer("sleeper-cell-05").slash_count, 0)  # type: ignore[union-attr]
        self.assertFalse(eng.get_bond("sleeper-cell-05").slashed)  # type: ignore[union-attr]

        # Sleeper cell waits past Day 365 taper (Day 420) and cheats
        slash = eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", True, 420)
        self.assertEqual(slash.verdict, AuditVerdict.WORKER_SLASHED)
        self.assertEqual(slash.rep_burned, 20)
        self.assertEqual(slash.debt_added, 100)
        self.assertEqual(slash.bond_slashed, 3)  # floor(15 * 2000 / 10000) == 3
        self.assertEqual(slash.propagated_peers, 2)
        self.assertEqual(slash.new_audit_rate_bps, BPS_DENOMINATOR)
        self.assertFalse(slash.e1_eligible_after)
        self.assertFalse(eng.is_e1_dispatch_eligible("sleeper-cell-05"))
        self.assertEqual(eng.compute_audit_rate_bps("sleeper-cell-05"), BPS_DENOMINATOR)

        bond_after = eng.get_bond("sleeper-cell-05")
        assert bond_after is not None
        self.assertTrue(bond_after.slashed)
        self.assertFalse(bond_after.active)

        with self.assertRaisesRegex(RuntimeError, "available unencumbered reputation"):
            eng.invite_peer("sleeper-cell-05", "sybil-child-06", 420, 5)

        for i in range(50):
            self.assertTrue(eng.should_audit_job(f"debt-job-{i}", "sleeper-cell-05", f"epoch-{i}"))

        for i in range(1, 10):
            clean = eng.resolve_audited_job(f"job-clean-{i}", "sleeper-cell-05", False, 420 + i)
            self.assertEqual(clean.verdict, AuditVerdict.CLEAN)
            self.assertFalse(clean.e1_eligible_after)
            self.assertEqual(clean.new_audit_rate_bps, BPS_DENOMINATOR)
            st = eng.get_peer("sleeper-cell-05")
            assert st is not None
            self.assertEqual(st.reputation, 0)
            self.assertEqual(st.reputation_debt, 100 - i * 10)

        retired = eng.resolve_audited_job("job-clean-10", "sleeper-cell-05", False, 430)
        self.assertTrue(retired.e1_eligible_after)
        st10 = eng.get_peer("sleeper-cell-05")
        assert st10 is not None
        self.assertEqual(st10.reputation_debt, 0)
        self.assertEqual(st10.reputation, 0)
        self.assertTrue(st10.graduated)
        self.assertEqual(st10.current_audit_rate_bps, BPS_DENOMINATOR)

        pos = eng.resolve_audited_job("job-clean-11", "sleeper-cell-05", False, 431)
        self.assertTrue(pos.e1_eligible_after)
        self.assertEqual(pos.new_audit_rate_bps, 800)
        st11 = eng.get_peer("sleeper-cell-05")
        assert st11 is not None
        self.assertEqual(st11.reputation, 10)

        # Hop-2 grandparent retains 800 + 625 == 1425 bps
        self.assertEqual(eng.compute_audit_rate_bps("peer-alpha-01"), 1_425)

        # Replay protection (exact and ASCII-whitespace-padded)
        with self.assertRaisesRegex(RuntimeError, "already resolved"):
            eng.resolve_audited_job("job-cheat-1", "sleeper-cell-05", False, 432)
        with self.assertRaisesRegex(RuntimeError, "already resolved"):
            eng.resolve_audited_job("  job-cheat-1  ", "sleeper-cell-05", False, 432)

    def test_03_anti_rehypothecation_and_single_slash_bond_lock(self) -> None:
        eng = AdaptiveAuditEngine()
        eng.register_founder("inviter-1", 0, 100)
        eng.invite_peer("inviter-1", "worker-a", 10, 70)
        self.assertEqual(eng.get_peer("inviter-1").staked_rep_locked, 70)  # type: ignore[union-attr]

        with self.assertRaisesRegex(RuntimeError, "available unencumbered reputation"):
            eng.invite_peer("inviter-1", "worker-b", 10, 40)
        with self.assertRaisesRegex(ValueError, "cannot invite itself"):
            eng.invite_peer("inviter-1", "inviter-1", 10, 10)

        eng.invite_peer("inviter-1", "worker-c", 10, 30)
        self.assertEqual(eng.get_peer("inviter-1").staked_rep_locked, 100)  # type: ignore[union-attr]
        with self.assertRaisesRegex(RuntimeError, "available unencumbered reputation"):
            eng.invite_peer("inviter-1", "worker-d", 10, 1)

        s1 = eng.resolve_audited_job("slash-a-1", "worker-a", True, 420)
        self.assertEqual(s1.bond_slashed, 14)
        inv_after_1 = eng.get_peer("inviter-1")
        assert inv_after_1 is not None
        self.assertEqual(inv_after_1.reputation, 86)
        self.assertEqual(inv_after_1.staked_rep_locked, 30)

        # Second slash on worker-a never re-slashes bond or disturbs sibling worker-c lock
        s2 = eng.resolve_audited_job("slash-a-2", "worker-a", True, 421)
        self.assertEqual(s2.bond_slashed, 0)
        inv_after_2 = eng.get_peer("inviter-1")
        assert inv_after_2 is not None
        self.assertEqual(inv_after_2.reputation, 86)
        self.assertEqual(inv_after_2.staked_rep_locked, 30)

    def test_04_bidirectional_3_hop_elevation_and_shift_wrap_guard(self) -> None:
        self.assertEqual(MAX_TREE_FLAG_DEPTH, 3)
        eng = AdaptiveAuditEngine(slash_audit_boost_bps=2_500)
        eng.register_founder("n0", 0, 500)
        for i in range(7):
            eng.invite_peer(f"n{i}", f"n{i + 1}", i + 1, 10)

        res = eng.resolve_audited_job("job-chain-slash", "n3", True, 420)
        self.assertEqual(res.propagated_peers, 6)
        self.assertEqual(res.bond_slashed, 2)
        self.assertEqual(eng.get_peer("n2").audit_boost_bps, 1_250)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n4").audit_boost_bps, 1_250)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n1").audit_boost_bps, 625)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n5").audit_boost_bps, 625)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n0").audit_boost_bps, 312)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n6").audit_boost_bps, 312)  # type: ignore[union-attr]
        self.assertEqual(eng.get_peer("n7").audit_boost_bps, 0)  # type: ignore[union-attr]

        # Shift-wrap regression (> 31 hops terminates cleanly at depth 30, zero >> 32 wraparound)
        deep = StakedProbationTree(max_flag_depth=40)
        for i in range(36):
            deep.record_invite(f"d{i}", f"d{i + 1}", 1, 10)
        targets = deep.compute_bidirectional_elevation("d0", 0x40000000)
        self.assertEqual(len(targets), 30)
        self.assertEqual(targets[-1].depth, 30)
        self.assertEqual(targets[-1].boost_bps, 1)

        # 0x80000000 right-shifted by 1 stays positive (no 32-bit signed truncation)
        tree = StakedProbationTree(max_flag_depth=4)
        tree.record_invite("a", "b", 0, 10)
        big_targets = tree.compute_bidirectional_elevation("a", 0x80000000)
        self.assertEqual(big_targets[0].boost_bps, 0x40000000)
        with self.assertRaisesRegex(ValueError, "delimiter"):
            tree.compute_bidirectional_elevation("bad|origin", 2_500)
        with self.assertRaisesRegex(ValueError, "NUL"):
            tree.compute_bidirectional_elevation("\x00origin", 2_500)

    def test_05_sybil_invariant_demurrage_and_residual_bond_taper(self) -> None:
        whale = apply_flat_sybil_invariant_demurrage(600_000, 400_000, 50)
        self.assertEqual(whale.burned, 5_000)
        self.assertEqual(whale.burned_liquid, 3_000)
        self.assertEqual(whale.burned_escrowed, 2_000)

        sybil_burn = sum(apply_flat_sybil_invariant_demurrage(60_000, 40_000, 50).burned for _ in range(10))
        self.assertEqual(sybil_burn, whale.burned)
        self.assertEqual(apply_flat_sybil_invariant_demurrage(0, 1_000_000, 50).burned, whale.burned)

        i64_dem = SybilInvariantDemurrage.apply(INT64_MAX, 0, 50)
        self.assertEqual(i64_dem.burned, 46_116_860_184_273_879)
        self.assertEqual(i64_dem.new_liquid, INT64_MAX - 46_116_860_184_273_879)

        # i64 saturating total burn when both liquid and escrowed are INT64_MAX at 100%
        sat_dem = SybilInvariantDemurrage.apply(INT64_MAX, INT64_MAX, 10_000)
        self.assertEqual(sat_dem.burned, INT64_MAX)
        big_dem = apply_flat_sybil_invariant_demurrage_bigint(INT64_MAX, INT64_MAX, 10_000)
        self.assertEqual(big_dem.burned, INT64_MAX * 2)

        # Residual bond floor & taper curve + Round-4 H6 negative checks
        bond = InviteBondSnapshot("founder-a", "sleeper-b", 100, 0, True, False)
        self.assertEqual(DEFAULT_RESIDUAL_BOND_BPS, 2_000)
        self.assertEqual(effective_stake_with_residual_floor(bond, 0), 100)
        self.assertEqual(effective_stake_with_residual_floor(bond, 90), 100)
        self.assertEqual(effective_stake_with_residual_floor(bond, 227), 60)
        self.assertEqual(effective_stake_with_residual_floor(bond, 365), 20)
        self.assertEqual(effective_stake_with_residual_floor(bond, 420), 20)
        self.assertEqual(effective_stake_with_residual_floor(bond, 3_650), 20)

        max_bond = InviteBondSnapshot("f", "w", INT64_MAX, 0, True, False)
        self.assertEqual(effective_stake_with_residual_floor(max_bond, 420), 1_844_674_407_370_955_161)
        self.assertEqual(effective_stake_with_residual_floor(max_bond, INT64_MAX), 1_844_674_407_370_955_161)

        neg_created = InviteBondSnapshot("f", "w", 100, -5, True, False)
        with self.assertRaisesRegex(ValueError, "non-negative"):
            effective_stake_with_residual_floor(neg_created, 10)
        self.assertEqual(effective_stake_with_residual_floor(bond, 10, -10, -5, 2_000), 20)
        self.assertEqual(effective_stake_with_residual_floor(bond, 10, -10, 0, 2_000), 20)

    def test_06_bounded_fifo_replay_cap_65536(self) -> None:
        eng = AdaptiveAuditEngine(room="kairos-fifo", genesis_id="kairos-fifo-gen")
        eng.register_founder("w1", 0, 500)
        for i in range(MAX_RESOLVED_JOBS + 5):
            eng.resolve_audited_job(f"j-{i}", "w1", False, 1)
        self.assertEqual(eng.resolved_job_count, MAX_RESOLVED_JOBS)
        # Oldest evicted job can be resolved again; newest job is still blocked
        eng.resolve_audited_job("j-0", "w1", False, 2)
        with self.assertRaisesRegex(RuntimeError, "already resolved"):
            eng.resolve_audited_job(f"j-{MAX_RESOLVED_JOBS + 4}", "w1", False, 2)

    def test_07_auditor_slash_and_summary(self) -> None:
        eng = create_default_r4_audit_engine()
        aud_res = eng.resolve_auditor_slash("job-bad-audit-1", "peer-delta-04")
        self.assertEqual(aud_res.verdict, AuditVerdict.AUDITOR_SLASHED)
        self.assertEqual(aud_res.rep_burned, 20)
        self.assertEqual(aud_res.debt_added, 100)
        self.assertEqual(aud_res.bond_slashed, 0)
        self.assertEqual(aud_res.propagated_peers, 0)
        self.assertEqual(aud_res.new_audit_rate_bps, BPS_DENOMINATOR)
        self.assertFalse(aud_res.e1_eligible_after)

        summary = eng.summary()
        self.assertEqual(summary.room, "kairos-r4-mainnet")
        self.assertEqual(summary.active_peers, 4)
        self.assertEqual(summary.graduated_peers, 2)
        self.assertEqual(summary.barred_debt_peers, 1)
        self.assertEqual(summary.total_slashes, 1)
        self.assertEqual(summary.residual_bond_floor_bps, 2_000)
        self.assertEqual(summary.sybil_demurrage_bps, 50)

    def test_08_deterministic_sha256_sampling_and_uniformity(self) -> None:
        eng = create_default_r4_audit_engine()
        room = "kairos-r4-mainnet"
        genesis = "kairos-genesis-2026-v1"
        worker = "peer-alpha-01"
        job_id = "job-deterministic-001"

        self.assertEqual(compute_audit_bucket(room, genesis, job_id, worker, "epoch-2026-block-26581"), 8_147)
        self.assertFalse(eng.should_audit_job(job_id, worker, "epoch-2026-block-26581"))
        self.assertEqual(compute_audit_bucket(room, genesis, job_id, worker, "epoch-42"), 9_400)
        self.assertEqual(compute_audit_bucket(room, genesis, job_id, worker, "epoch-2026-block-2"), 356)
        self.assertTrue(eng.should_audit_job(job_id, worker, "epoch-2026-block-2"))

        audited = sum(1 for i in range(10_000) if eng.should_audit_job(f"job-{i}", worker, "epoch-sample-test"))
        self.assertGreaterEqual(audited, 720)
        self.assertLessEqual(audited, 880)

    def test_09_round6_nul_c0_utf8_bytes_saturation_backdate_and_validation(self) -> None:
        eng = create_default_r4_audit_engine()

        # trim_ascii_whitespace strips ONLY ASCII whitespace (SP, HT, LF, CR, FF, VT), never C0 or Unicode
        self.assertEqual(trim_ascii_whitespace(" \t\n\r\f\vabc \t\r\n"), "abc")
        self.assertEqual(trim_ascii_whitespace("\x00abc\x00"), "\x00abc\x00")
        self.assertEqual(trim_ascii_whitespace("\x01abc\x1f"), "\x01abc\x1f")
        self.assertEqual(trim_ascii_whitespace("\u3000abc\u00a0"), "\u3000abc\u00a0")

        # NUL & C0 bypass prevention in lookup & execution
        self.assertIsNone(eng.get_peer("\x00peer-alpha-01"))
        self.assertIsNone(eng.get_peer("\x01peer-alpha-01"))
        self.assertIsNone(eng.get_peer("\x1fpeer-alpha-01"))
        self.assertIsNone(eng.get_peer("\u3000peer-alpha-01"))
        self.assertIsNone(eng.get_bond("\x00peer-gamma-03"))
        with self.assertRaisesRegex(ValueError, "NUL"):
            eng.should_audit_job("\x00job-1", "peer-alpha-01", "ep")
        with self.assertRaisesRegex(ValueError, "NUL"):
            eng.should_audit_job("job-1\x00", "peer-alpha-01", "ep")
        with self.assertRaisesRegex(ValueError, "NUL"):
            eng.should_audit_job("job-1", "peer-alpha-01", "ep\x00inject")
        with self.assertRaisesRegex(ValueError, "delimiter"):
            eng.should_audit_job("job|inject", "peer-alpha-01", "ep")
        with self.assertRaisesRegex(ValueError, "delimiter"):
            eng.should_audit_job("job-1", "peer|alpha", "ep")
        with self.assertRaisesRegex(ValueError, "delimiter"):
            eng.should_audit_job("job-1", "peer-alpha-01", "ep|inject")

        # 128 UTF-8 byte length cap (32 4-byte emojis == 128 bytes OK; 33 == 132 bytes rejected)
        emoji32 = "\U0001F600" * 32
        emoji33 = "\U0001F600" * 33
        self.assertEqual(len(emoji32.encode("utf-8")), MAX_JOB_ID_LEN)
        self.assertEqual(len(emoji33.encode("utf-8")), 132)
        bucket = compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", emoji32, "peer-alpha-01", "ep")
        self.assertTrue(0 <= bucket < BPS_DENOMINATOR)
        with self.assertRaisesRegex(ValueError, "exceeds 128 UTF-8 bytes"):
            compute_audit_bucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", emoji33, "peer-alpha-01", "ep")
        with self.assertRaisesRegex(ValueError, "exceeds 128 UTF-8 bytes"):
            eng.resolve_audited_job("x" * (MAX_JOB_ID_LEN + 1), "peer-alpha-01", False, 1)

        # Direct effective_bond_stake validates before returning 0 for unknown peers
        self.assertEqual(eng.effective_bond_stake("peer-gamma-03", 420), 20)
        self.assertEqual(eng.effective_bond_stake("unknown-peer-99", 420), 0)
        with self.assertRaisesRegex(ValueError, "delimiter"):
            eng.effective_bond_stake("bad|peer", 420)
        with self.assertRaisesRegex(ValueError, "NUL"):
            eng.effective_bond_stake("\x00peer", 420)
        with self.assertRaisesRegex(ValueError, "empty"):
            eng.effective_bond_stake("   ", 420)
        with self.assertRaisesRegex(ValueError, "non-negative"):
            eng.effective_bond_stake("unknown-peer-99", -1)

        # Chronological backdate guards (invite_peer & resolve_audited_job on founders)
        chrono = AdaptiveAuditEngine(room="kairos-chrono", genesis_id="kairos-chrono-gen")
        chrono.register_founder("late-founder", 50, 500)
        with self.assertRaisesRegex(ValueError, r"inviter\.joined_day"):
            chrono.invite_peer("late-founder", "early-child", 49, 50)
        self.assertEqual(chrono.get_peer("late-founder").staked_rep_locked, 0)  # type: ignore[union-attr]
        self.assertIsNone(chrono.get_peer("early-child"))
        with self.assertRaisesRegex(ValueError, r"peer\.joined_day"):
            chrono.resolve_audited_job("early-clean", "late-founder", False, 49)
        with self.assertRaisesRegex(ValueError, r"peer\.joined_day"):
            chrono.resolve_audited_job("early-slash", "late-founder", True, 49)
        self.assertEqual(chrono.get_peer("late-founder").verified_jobs, 0)  # type: ignore[union-attr]
        self.assertEqual(chrono.get_peer("late-founder").slash_count, 0)  # type: ignore[union-attr]
        self.assertEqual(chrono.resolved_job_count, 0)
        chrono.invite_peer("late-founder", "valid-child", 50, 50)
        chrono.resolve_audited_job("early-clean", "late-founder", False, 50)
        self.assertEqual(chrono.get_peer("late-founder").verified_jobs, 1)  # type: ignore[union-attr]

        # i64 saturation at 2**63 - 1 on sat_add_i64, reputation, and reputation_debt
        self.assertEqual(sat_add_i64(INT64_MAX - 5, 10), INT64_MAX)
        self.assertEqual(sat_add_i64(INT64_MAX, INT64_MAX), INT64_MAX)
        sat_rep = AdaptiveAuditEngine(room="kairos-sat-rep", genesis_id="kairos-sat-gen")
        sat_rep.register_founder("whale-rep", 0, INT64_MAX - 5)
        sat_rep.resolve_audited_job("sat-clean-1", "whale-rep", False, 1)
        self.assertEqual(sat_rep.get_peer("whale-rep").reputation, INT64_MAX)  # type: ignore[union-attr]

        sat_debt = AdaptiveAuditEngine(EngineConfig(room="kairos-sat-debt", genesis_id="kairos-sat-gen", divergence_rep_slash=INT64_MAX - 5))
        sat_debt.register_founder("debt-peer", 0, 0)
        sat_debt.resolve_audited_job("sat-slash-1", "debt-peer", True, 1)
        sat_debt.resolve_audited_job("sat-slash-2", "debt-peer", True, 2)
        self.assertEqual(sat_debt.get_peer("debt-peer").reputation_debt, INT64_MAX)  # type: ignore[union-attr]

        # Config validation & bool-as-int rejection
        with self.assertRaises(ValueError):
            EngineConfig(clean_rep_gain=0)
        with self.assertRaises(ValueError):
            EngineConfig(divergence_rep_slash=-5)
        with self.assertRaises(ValueError):
            EngineConfig(base_rate_bps=10_001)
        with self.assertRaises(ValueError):
            EngineConfig(full_bond_days=200, taper_end_days=100)
        with self.assertRaises(ValueError):
            EngineConfig(room="bad|room")
        with self.assertRaises(ValueError):
            EngineConfig(room="bad\x00room")
        with self.assertRaises(TypeError):
            EngineConfig(clean_rep_gain=True)  # type: ignore[arg-type]

    def test_10_canonical_conformance_json_exact_sha256_and_length(self) -> None:
        canonical_line = build_canonical_conformance_json() + "\n"
        raw = canonical_line.encode("utf-8")
        self.assertEqual(len(raw), 938)
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "c25f4b7b7f490908019b3915543bd02e2957ae702bb03cc6ec3a0217971f3854",
        )


if __name__ == "__main__":
    unittest.main()
