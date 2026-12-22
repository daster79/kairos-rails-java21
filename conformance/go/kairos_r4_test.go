// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors

package main

import (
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
