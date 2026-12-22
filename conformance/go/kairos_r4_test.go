// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

package main

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

func TestCanonicalConformanceSuite(t *testing.T) {
	out := runConformanceSuite()
	for _, want := range []string{
		`"sha256_kat_ok":true`,
		`"sha256_bucket":8147`,
		`"sha256_bucket_epoch42":9400`,
		`"sha256_bucket_trigger":356`,
		`"founder_lineage_prefix":"cea95e4972e6084a"`,
		`"sleeper_bond_slashed":3`,
		`"sleeper_reslash_bond":0`,
		`"c3_rehypothecation_blocked":true`,
		`"demurrage_i64max_burn":46116860184273879`,
		`"bond_i64max_floor":1844674407370955161`,
		`"fifo_cap_verified":65536`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("canonical conformance output missing %s\ngot: %s", want, out)
		}
	}
}

func TestOverflowFreeBondAndDemurrageEdges(t *testing.T) {
	_, _, burn := applyFlatSybilInvariantDemurrage(math.MaxInt64, 0, 50)
	if burn != 46116860184273879 {
		t.Fatalf("expected i64max demurrage burn 46116860184273879, got %d", burn)
	}
	b := InviteBond{Inviter: "f", Invitee: "w", StakedReputation: math.MaxInt64, CreatedDay: 0, Active: true}
	mid, err := b.EffectiveStakeWithResidualFloor(227, 90, 365, 2000)
	if err != nil {
		t.Fatalf("unexpected error on mid-taper i64max: %v", err)
	}
	floor, err := b.EffectiveStakeWithResidualFloor(420, 90, 365, 2000)
	if err != nil {
		t.Fatalf("unexpected error on floor i64max: %v", err)
	}
	if mid <= floor || mid >= math.MaxInt64 {
		t.Fatalf("mid-taper out of bounds: mid=%d floor=%d", mid, floor)
	}
}

func TestConcurrentReadOnlyAuditSamplingRaceFree(t *testing.T) {
	eng := NewDefaultR4AuditEngine()
	var wg sync.WaitGroup
	errCh := make(chan error, 8)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				b, err := computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581")
				if err != nil {
					errCh <- err
					return
				}
				if b != 8147 {
					t.Errorf("worker %d got bucket %d, want 8147", worker, b)
					return
				}
				trig, err := eng.ShouldAuditJob("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2")
				if err != nil || !trig {
					t.Errorf("worker %d trigger failed: trig=%v err=%v", worker, trig, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent audit error: %v", err)
	}
}

func TestRound6SaturationBackdateAndRingBuffer(t *testing.T) {
	eng, err := NewR4AuditEngine("kairos-r6", "kairos-r6-gen")
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	if err := eng.RegisterFounder("late-f", 50, math.MaxInt64-5); err != nil {
		t.Fatalf("register founder: %v", err)
	}
	if err := eng.InvitePeer("late-f", "early-c", 49, 10); err == nil {
		t.Fatal("expected invite before inviter.JoinedDay to fail")
	}
	if _, err := eng.ResolveAuditedJob("early-j", "late-f", false, 49); err == nil {
		t.Fatal("expected founder job before JoinedDay to fail")
	}
	if _, err := eng.ResolveAuditedJob("\x00job-1", "late-f", false, 50); err == nil {
		t.Fatal("expected leading NUL job_id to fail")
	}
	if _, err := eng.ResolveAuditedJob("job-1\x00", "late-f", false, 50); err == nil {
		t.Fatal("expected trailing NUL job_id to fail")
	}
	if _, err := eng.ResolveAuditedJob("sat-clean", "late-f", false, 50); err != nil {
		t.Fatalf("sat clean failed: %v", err)
	}
	if eng.peers["late-f"].Reputation != math.MaxInt64 {
		t.Fatalf("expected saturated reputation MaxInt64, got %d", eng.peers["late-f"].Reputation)
	}
	eng.divergenceRepSlash = math.MaxInt64 - 5
	if err := eng.RegisterFounder("debt-f", 0, 0); err != nil {
		t.Fatalf("register debt-f: %v", err)
	}
	if _, err := eng.ResolveAuditedJob("sat-s1", "debt-f", true, 1); err != nil {
		t.Fatalf("sat-s1: %v", err)
	}
	if _, err := eng.ResolveAuditedJob("sat-s2", "debt-f", true, 2); err != nil {
		t.Fatalf("sat-s2: %v", err)
	}
	if eng.peers["debt-f"].ReputationDebt != math.MaxInt64 {
		t.Fatalf("expected saturated reputationDebt MaxInt64, got %d", eng.peers["debt-f"].ReputationDebt)
	}

	ringEng, err := NewR4AuditEngine("kairos-ring", "kairos-ring-gen")
	if err != nil {
		t.Fatalf("ring engine: %v", err)
	}
	if err := ringEng.RegisterFounder("w1", 0, 500); err != nil {
		t.Fatalf("register w1: %v", err)
	}
	total := MaxResolvedJobs*2 + 7
	for i := 0; i < total; i++ {
		if _, err := ringEng.ResolveAuditedJob(fmt.Sprintf("r-%d", i), "w1", false, 1); err != nil {
			t.Fatalf("ring job %d failed: %v", i, err)
		}
	}
	if len(ringEng.resolvedJobs) != MaxResolvedJobs {
		t.Fatalf("expected %d resolved jobs, got %d", MaxResolvedJobs, len(ringEng.resolvedJobs))
	}
	if _, ok := ringEng.resolvedJobs["r-0"]; ok {
		t.Fatal("expected r-0 to be evicted")
	}
	if _, ok := ringEng.resolvedJobs[fmt.Sprintf("r-%d", total-1)]; !ok {
		t.Fatal("expected newest job to be retained")
	}
}
