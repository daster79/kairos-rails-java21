// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Kairos Rails Contributors
//
// Standalone zero-dependency Go conformance engine & canonical JSON parity runner
// for Kairos Rails R4. Bit-for-bit identical to Java 21, TypeScript, JavaScript (ESM), ISO C11, C++20, and Rust.

package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"os"
	"strings"
)

const (
	BpsDenominator         = 10_000
	DefaultResidualBondBps = 2_000
	MaxTreeFlagDepth       = 3
	MaxResolvedJobs        = 65_536
	MaxJobIDLength         = 128
)

type AuditVerdict string

const (
	VerdictClean          AuditVerdict = "CLEAN"
	VerdictWorkerSlashed  AuditVerdict = "WORKER_SLASHED"
	VerdictAuditorSlashed AuditVerdict = "AUDITOR_SLASHED"
)

type PeerAuditState struct {
	PeerID                 string
	InvitedBy              string
	LineageRoot            string
	JoinedDay              int64
	Reputation             int64
	ReputationDebt         int64
	StakedRepLocked        int64
	Graduated              bool
	ConsecutiveCleanAudits int64
	VerifiedJobs           int64
	SlashCount             int64
	AuditBoostBps          int
	CurrentAuditRateBps    int
	E1DispatchEligible     bool
}

type InviteBond struct {
	Inviter          string
	Invitee          string
	StakedReputation int64
	CreatedDay       int64
	Active           bool
	Slashed          bool
}

type AuditResolution struct {
	JobID           string
	WorkerID        string
	Verdict         AuditVerdict
	RepBurned       int64
	DebtAdded       int64
	BondSlashed     int64
	PropagatedPeers int
	NewAuditRateBps int
	E1EligibleAfter bool
}

func sha256DomainHex(domain string, payload []byte) (string, error) {
	if domain == "" || strings.ContainsRune(domain, '\x00') {
		return "", errors.New("kairos r4: domain must be non-empty and contain no NUL bytes")
	}
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write([]byte{0x00})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func satAddI64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func mulDivBps(x int64, bps int) int64 {
	if x <= 0 || bps <= 0 {
		return 0
	}
	if bps >= BpsDenominator {
		return x
	}
	b := int64(bps)
	return (x/BpsDenominator)*b + ((x%BpsDenominator)*b)/BpsDenominator
}

func mulDivU64(a, b, d uint64) uint64 {
	if a == 0 || b == 0 || d == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	q, _ := bits.Div64(hi, lo, d)
	return q
}

func (b InviteBond) EffectiveStakeWithResidualFloor(currentDay, fullBondDays, taperEndDays int64, residualBondBps int) (int64, error) {
	if b.CreatedDay < 0 {
		return 0, errors.New("kairos r4: bond.CreatedDay must be non-negative")
	}
	if currentDay < 0 {
		return 0, errors.New("kairos r4: currentDay must be non-negative")
	}
	if currentDay < b.CreatedDay {
		return 0, errors.New("kairos r4: currentDay cannot precede bond.CreatedDay")
	}
	if b.Slashed || b.StakedReputation <= 0 {
		return 0, nil
	}
	if residualBondBps < 0 {
		residualBondBps = 0
	}
	if residualBondBps > BpsDenominator {
		residualBondBps = BpsDenominator
	}
	floorVal := mulDivBps(b.StakedReputation, residualBondBps)
	if !b.Active {
		return floorVal, nil
	}
	elapsed := uint64(currentDay - b.CreatedDay)
	var fullDays uint64
	if fullBondDays > 0 {
		fullDays = uint64(fullBondDays)
	}
	if elapsed <= fullDays {
		return b.StakedReputation, nil
	}
	if taperEndDays <= 0 || uint64(taperEndDays) <= fullDays || elapsed >= uint64(taperEndDays) {
		return floorVal, nil
	}
	taperDays := uint64(taperEndDays)
	span := taperDays - fullDays
	rem := taperDays - elapsed
	diff := uint64(b.StakedReputation - floorVal)
	tapered := floorVal + int64(mulDivU64(diff, rem, span))
	if tapered < floorVal {
		return floorVal, nil
	}
	return tapered, nil
}

func applyFlatSybilInvariantDemurrage(liquidCents, escrowedCents int64, demurrageBps int) (int64, int64, int64) {
	if liquidCents < 0 {
		liquidCents = 0
	}
	if escrowedCents < 0 {
		escrowedCents = 0
	}
	if demurrageBps <= 0 {
		return liquidCents, escrowedCents, 0
	}
	burnLiq := mulDivBps(liquidCents, demurrageBps)
	burnEsc := mulDivBps(escrowedCents, demurrageBps)
	totalBurn := satAddI64(burnLiq, burnEsc)
	return liquidCents - burnLiq, escrowedCents - burnEsc, totalBurn
}

func validateCleanID(val, field string) (string, error) {
	if strings.ContainsAny(val, "|\x00") {
		return "", fmt.Errorf("kairos r4: invalid %s", field)
	}
	id := strings.TrimSpace(val)
	if id == "" || len(id) > MaxJobIDLength {
		return "", fmt.Errorf("kairos r4: invalid %s", field)
	}
	return id, nil
}

func computeAuditBucket(room, genesisID, jobID, workerID, epochEntropy string) (uint32, error) {
	r, err := validateCleanID(room, "room")
	if err != nil {
		return 0, err
	}
	g, err := validateCleanID(genesisID, "genesis_id")
	if err != nil {
		return 0, err
	}
	jid, err := validateCleanID(jobID, "job_id")
	if err != nil {
		return 0, err
	}
	wid, err := validateCleanID(workerID, "worker_id")
	if err != nil {
		return 0, err
	}
	if strings.ContainsAny(epochEntropy, "|\x00") {
		return 0, errors.New("kairos r4: epoch_entropy must not contain '|' or NUL")
	}
	msg := "kairos-audit-select-v2|" + r + "|" + g + "|" + jid + "|" + wid + "|" + epochEntropy
	sum := sha256.Sum256([]byte(msg))
	sample := binary.BigEndian.Uint64(sum[:8])
	return uint32(sample % BpsDenominator), nil
}

type R4AuditEngine struct {
	room               string
	genesisID          string
	baseRateBps        int
	minFloorBps        int
	probationRateBps   int
	cleanRepGain       int64
	divergenceRepSlash int64
	slashAuditBoostBps int
	cleanBoostDecayBps int
	residualBondBps    int
	fullBondDays       int64
	taperEndDays       int64
	demurrageBps       int
	peers              map[string]*PeerAuditState
	children           map[string][]string
	bonds              map[string]*InviteBond
	resolvedJobs       map[string]AuditVerdict
	resolvedRing       [MaxResolvedJobs]string
	resolvedHead       int
}

func NewR4AuditEngine(room, genesisID string) (*R4AuditEngine, error) {
	r, err := validateCleanID(room, "room")
	if err != nil {
		return nil, err
	}
	g, err := validateCleanID(genesisID, "genesis_id")
	if err != nil {
		return nil, err
	}
	return &R4AuditEngine{
		room:               r,
		genesisID:          g,
		baseRateBps:        800,
		minFloorBps:        500,
		probationRateBps:   3500,
		cleanRepGain:       10,
		divergenceRepSlash: 120,
		slashAuditBoostBps: 2500,
		cleanBoostDecayBps: 250,
		residualBondBps:    DefaultResidualBondBps,
		fullBondDays:       90,
		taperEndDays:       365,
		demurrageBps:       50,
		peers:              make(map[string]*PeerAuditState),
		children:           make(map[string][]string),
		bonds:              make(map[string]*InviteBond),
		resolvedJobs:       make(map[string]AuditVerdict),
	}, nil
}

func NewDefaultR4AuditEngine() *R4AuditEngine {
	e, err := NewR4AuditEngine("kairos-r4-mainnet", "kairos-genesis-2026-v1")
	if err != nil {
		panic(err)
	}
	mustNoErr(e.RegisterFounder("peer-alpha-01", 0, 500), "alpha")
	mustNoErr(e.RegisterFounder("peer-beta-02", 0, 500), "beta")
	mustNoErr(e.InvitePeer("peer-alpha-01", "peer-gamma-03", 10, 100), "gamma")
	mustNoErr(e.InvitePeer("peer-beta-02", "peer-delta-04", 30, 80), "delta")
	return e
}

func (e *R4AuditEngine) RegisterFounder(peerID string, day, initialRep int64) error {
	id, err := validateCleanID(peerID, "peer_id")
	if err != nil {
		return err
	}
	if day < 0 || initialRep < 0 {
		return errors.New("kairos r4: day and initialRep must be non-negative")
	}
	if _, exists := e.peers[id]; exists {
		return fmt.Errorf("kairos r4: duplicate peer %q", id)
	}
	lineage, err := sha256DomainHex("kairos-founder-lineage-v2", []byte(e.room+"|"+id))
	if err != nil {
		return err
	}
	st := &PeerAuditState{
		PeerID:      id,
		LineageRoot: lineage,
		JoinedDay:   day,
		Reputation:  initialRep,
		Graduated:   true,
	}
	e.refreshDerived(st)
	e.peers[id] = st
	return nil
}

func (e *R4AuditEngine) InvitePeer(inviterID, inviteeID string, day, stakeRep int64) error {
	if day < 0 || stakeRep <= 0 {
		return errors.New("kairos r4: day >= 0 and stakeRep > 0 required")
	}
	invID, err := validateCleanID(inviterID, "inviter_id")
	if err != nil {
		return err
	}
	id, err := validateCleanID(inviteeID, "invitee_id")
	if err != nil {
		return err
	}
	if invID == id {
		return errors.New("kairos r4: peer cannot invite itself")
	}
	inviter, ok := e.peers[invID]
	if !ok {
		return fmt.Errorf("kairos r4: unknown inviter %q", invID)
	}
	if day < inviter.JoinedDay {
		return errors.New("kairos r4: day cannot precede inviter.JoinedDay")
	}
	if _, exists := e.peers[id]; exists {
		return fmt.Errorf("kairos r4: duplicate peer %q", id)
	}
	avail := inviter.Reputation - inviter.StakedRepLocked
	if inviter.ReputationDebt > 0 || avail < stakeRep {
		return errors.New("kairos r4: inviter lacks unlocked clean reputation")
	}
	inviter.StakedRepLocked += stakeRep
	st := &PeerAuditState{
		PeerID:      id,
		InvitedBy:   inviter.PeerID,
		LineageRoot: inviter.LineageRoot,
		JoinedDay:   day,
		Reputation:  20,
		Graduated:   false,
	}
	e.refreshDerived(st)
	e.peers[id] = st
	e.children[inviter.PeerID] = append(e.children[inviter.PeerID], id)
	e.bonds[id] = &InviteBond{
		Inviter:          inviter.PeerID,
		Invitee:          id,
		StakedReputation: stakeRep,
		CreatedDay:       day,
		Active:           true,
		Slashed:          false,
	}
	return nil
}

func (e *R4AuditEngine) ComputeAuditRateBps(peerID string) (int, error) {
	p, ok := e.peers[strings.TrimSpace(peerID)]
	if !ok {
		return 0, fmt.Errorf("kairos r4: unknown peer %q", peerID)
	}
	return e.computeAuditRate(p), nil
}

func (e *R4AuditEngine) computeAuditRate(p *PeerAuditState) int {
	if p.ReputationDebt > 0 || (p.Graduated && p.Reputation == 0) {
		return BpsDenominator
	}
	base := e.probationRateBps
	if p.Graduated {
		base = e.baseRateBps
		if e.minFloorBps > base {
			base = e.minFloorBps
		}
	}
	rate := base + p.AuditBoostBps
	if rate > BpsDenominator {
		rate = BpsDenominator
	}
	return rate
}

func (e *R4AuditEngine) refreshDerived(p *PeerAuditState) {
	p.CurrentAuditRateBps = e.computeAuditRate(p)
	p.E1DispatchEligible = p.ReputationDebt == 0
}

func (e *R4AuditEngine) ShouldAuditJob(jobID, workerID, epochEntropy string) (bool, error) {
	jid, err := validateCleanID(jobID, "job_id")
	if err != nil {
		return false, err
	}
	wid, err := validateCleanID(workerID, "worker_id")
	if err != nil {
		return false, err
	}
	rate, err := e.ComputeAuditRateBps(wid)
	if err != nil {
		return false, err
	}
	bucket, err := computeAuditBucket(e.room, e.genesisID, jid, wid, epochEntropy)
	if err != nil {
		return false, err
	}
	return bucket < uint32(rate), nil
}

func (e *R4AuditEngine) recordResolvedJob(jobID string, v AuditVerdict) {
	if len(e.resolvedJobs) >= MaxResolvedJobs {
		evict := e.resolvedRing[e.resolvedHead]
		delete(e.resolvedJobs, evict)
		e.resolvedRing[e.resolvedHead] = jobID
		e.resolvedHead = (e.resolvedHead + 1) % MaxResolvedJobs
	} else {
		idx := (e.resolvedHead + len(e.resolvedJobs)) % MaxResolvedJobs
		e.resolvedRing[idx] = jobID
	}
	e.resolvedJobs[jobID] = v
}

func (e *R4AuditEngine) ResolveAuditedJob(jobID, workerID string, diverged bool, currentDay int64) (AuditResolution, error) {
	jid, err := validateCleanID(jobID, "job_id")
	if err != nil {
		return AuditResolution{}, err
	}
	wid, err := validateCleanID(workerID, "worker_id")
	if err != nil {
		return AuditResolution{}, err
	}
	if currentDay < 0 {
		return AuditResolution{}, errors.New("kairos r4: currentDay must be >= 0")
	}
	if _, dup := e.resolvedJobs[jid]; dup {
		return AuditResolution{}, fmt.Errorf("kairos r4: job already resolved: %q", jid)
	}
	p, ok := e.peers[wid]
	if !ok {
		return AuditResolution{}, fmt.Errorf("kairos r4: unknown worker %q", wid)
	}
	if bond, hasBond := e.bonds[wid]; hasBond && currentDay < bond.CreatedDay {
		return AuditResolution{}, errors.New("kairos r4: currentDay cannot precede bond.CreatedDay")
	}
	if currentDay < p.JoinedDay {
		return AuditResolution{}, errors.New("kairos r4: currentDay cannot precede peer.JoinedDay")
	}

	if !diverged {
		e.recordResolvedJob(jid, VerdictClean)
		p.VerifiedJobs++
		p.ConsecutiveCleanAudits++
		gain := e.cleanRepGain
		if p.ReputationDebt > 0 {
			if gain >= p.ReputationDebt {
				gain -= p.ReputationDebt
				p.ReputationDebt = 0
			} else {
				p.ReputationDebt -= gain
				gain = 0
			}
		}
		p.Reputation = satAddI64(p.Reputation, gain)
		if p.AuditBoostBps > 0 {
			p.AuditBoostBps -= e.cleanBoostDecayBps
			if p.AuditBoostBps < 0 {
				p.AuditBoostBps = 0
			}
		}
		if !p.Graduated && p.VerifiedJobs >= 10 && p.ReputationDebt == 0 {
			p.Graduated = true
		}
		e.refreshDerived(p)
		return AuditResolution{
			JobID: jid, WorkerID: wid, Verdict: VerdictClean,
			NewAuditRateBps: p.CurrentAuditRateBps, E1EligibleAfter: p.E1DispatchEligible,
		}, nil
	}

	e.recordResolvedJob(jid, VerdictWorkerSlashed)
	p.SlashCount++
	p.ConsecutiveCleanAudits = 0
	var repBurned, debtAdded int64
	if p.Reputation >= e.divergenceRepSlash {
		repBurned = e.divergenceRepSlash
		p.Reputation -= e.divergenceRepSlash
	} else {
		repBurned = p.Reputation
		debtAdded = e.divergenceRepSlash - p.Reputation
		p.Reputation = 0
		p.ReputationDebt = satAddI64(p.ReputationDebt, debtAdded)
	}
	p.AuditBoostBps += e.slashAuditBoostBps
	if p.AuditBoostBps > BpsDenominator {
		p.AuditBoostBps = BpsDenominator
	}
	e.refreshDerived(p)

	var bondSlashed int64
	if bond, hasBond := e.bonds[wid]; hasBond && !bond.Slashed {
		eff, err := bond.EffectiveStakeWithResidualFloor(currentDay, e.fullBondDays, e.taperEndDays, e.residualBondBps)
		if err != nil {
			return AuditResolution{}, err
		}
		bond.Slashed = true
		bond.Active = false
		if inv, ok := e.peers[bond.Inviter]; ok {
			if eff > 0 {
				bondSlashed = eff
				if inv.Reputation >= eff {
					inv.Reputation -= eff
				} else {
					inv.ReputationDebt = satAddI64(inv.ReputationDebt, eff-inv.Reputation)
					inv.Reputation = 0
				}
			}
			if inv.StakedRepLocked >= bond.StakedReputation {
				inv.StakedRepLocked -= bond.StakedReputation
			} else {
				inv.StakedRepLocked = 0
			}
			e.refreshDerived(inv)
		}
	}

	propagated := e.propagateAuditBoost(wid, e.slashAuditBoostBps)
	return AuditResolution{
		JobID: jid, WorkerID: wid, Verdict: VerdictWorkerSlashed,
		RepBurned: repBurned, DebtAdded: debtAdded, BondSlashed: bondSlashed,
		PropagatedPeers: propagated, NewAuditRateBps: p.CurrentAuditRateBps,
		E1EligibleAfter: p.E1DispatchEligible,
	}, nil
}

func (e *R4AuditEngine) ResolveAuditorSlash(jobID, auditorID string) (AuditResolution, error) {
	jid, err := validateCleanID(jobID, "job_id")
	if err != nil {
		return AuditResolution{}, err
	}
	aid, err := validateCleanID(auditorID, "auditor_id")
	if err != nil {
		return AuditResolution{}, err
	}
	if _, dup := e.resolvedJobs[jid]; dup {
		return AuditResolution{}, fmt.Errorf("kairos r4: job already resolved: %q", jid)
	}
	p, ok := e.peers[aid]
	if !ok {
		return AuditResolution{}, fmt.Errorf("kairos r4: unknown auditor %q", aid)
	}
	e.recordResolvedJob(jid, VerdictAuditorSlashed)
	p.SlashCount++
	p.ConsecutiveCleanAudits = 0
	var repBurned, debtAdded int64
	if p.Reputation >= e.divergenceRepSlash {
		repBurned = e.divergenceRepSlash
		p.Reputation -= e.divergenceRepSlash
	} else {
		repBurned = p.Reputation
		debtAdded = e.divergenceRepSlash - p.Reputation
		p.Reputation = 0
		p.ReputationDebt = satAddI64(p.ReputationDebt, debtAdded)
	}
	p.AuditBoostBps += e.slashAuditBoostBps
	if p.AuditBoostBps > BpsDenominator {
		p.AuditBoostBps = BpsDenominator
	}
	e.refreshDerived(p)
	return AuditResolution{
		JobID: jid, WorkerID: aid, Verdict: VerdictAuditorSlashed,
		RepBurned: repBurned, DebtAdded: debtAdded,
		NewAuditRateBps: p.CurrentAuditRateBps, E1EligibleAfter: p.E1DispatchEligible,
	}, nil
}

func (e *R4AuditEngine) propagateAuditBoost(originID string, initialBoost int) int {
	type hop struct {
		id    string
		depth int
	}
	visited := map[string]bool{originID: true}
	queue := []hop{{id: originID, depth: 0}}
	affected := 0
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth >= MaxTreeFlagDepth {
			continue
		}
		nextDepth := cur.depth + 1
		boost := 0
		if initialBoost > 0 && nextDepth < 31 {
			boost = initialBoost >> nextDepth
		}
		if boost <= 0 {
			continue
		}
		var neighbors []string
		if p, ok := e.peers[cur.id]; ok && p.InvitedBy != "" {
			neighbors = append(neighbors, p.InvitedBy)
		}
		neighbors = append(neighbors, e.children[cur.id]...)
		for _, nb := range neighbors {
			if visited[nb] {
				continue
			}
			visited[nb] = true
			if np, ok := e.peers[nb]; ok {
				np.AuditBoostBps += boost
				if np.AuditBoostBps > BpsDenominator {
					np.AuditBoostBps = BpsDenominator
				}
				e.refreshDerived(np)
				affected++
				queue = append(queue, hop{id: nb, depth: nextDepth})
			}
		}
	}
	return affected
}

func must(cond bool, msg string) {
	if !cond {
		fmt.Fprintf(os.Stderr, "ASSERTION FAILED: %s\n", msg)
		os.Exit(1)
	}
}

func mustNoErr(err error, msg string) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "UNEXPECTED ERROR (%s): %v\n", msg, err)
		os.Exit(1)
	}
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func runConformanceSuite() string {
	// 1. SHA-256 KATs
	must(sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "empty kat")
	must(sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "abc kat")
	must(sha256Hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "two-block kat")
	sha256KatOk := true

	// 2. Sleeper cell at Day 420 + persistent debt + recovery
	eng := NewDefaultR4AuditEngine()
	mustNoErr(eng.InvitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15), "invite sleeper")
	must(eng.InvitePeer("peer-gamma-03", "rehypothecated", 21, 10) != nil, "rehypothecation blocked")
	_, err := eng.ResolveAuditedJob("job-backdate", "sleeper-cell-05", true, 19)
	must(err != nil && eng.peers["sleeper-cell-05"].SlashCount == 0, "atomic backdate rejected")

	slash, err := eng.ResolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420)
	mustNoErr(err, "sleeper slash")
	must(slash.RepBurned == 20 && slash.DebtAdded == 100 && slash.BondSlashed == 3 && slash.PropagatedPeers == 2, "sleeper slash fields")
	must(slash.NewAuditRateBps == BpsDenominator && !slash.E1EligibleAfter, "debt bars E1")
	must(eng.InvitePeer("sleeper-cell-05", "child", 420, 5) != nil, "debt peer cannot invite")

	for i := 1; i <= 10; i++ {
		_, err = eng.ResolveAuditedJob(fmt.Sprintf("job-clean-%d", i), "sleeper-cell-05", false, int64(420+i))
		mustNoErr(err, "clean job")
	}
	must(eng.peers["sleeper-cell-05"].ReputationDebt == 0 && eng.peers["sleeper-cell-05"].Graduated, "debt cleared & graduated")
	pos, err := eng.ResolveAuditedJob("job-clean-11", "sleeper-cell-05", false, 431)
	mustNoErr(err, "clean 11")
	must(eng.peers["sleeper-cell-05"].Reputation == 10 && pos.NewAuditRateBps == 800 && pos.E1EligibleAfter, "recovered")
	_, dupErr := eng.ResolveAuditedJob("  job-cheat-1  ", "sleeper-cell-05", false, 432)
	must(dupErr != nil, "trimmed replay blocked")

	reslashEng := NewDefaultR4AuditEngine()
	mustNoErr(reslashEng.InvitePeer("peer-gamma-03", "sleeper-cell-05", 20, 15), "reslash invite")
	r1, err := reslashEng.ResolveAuditedJob("job-cheat-1", "sleeper-cell-05", true, 420)
	mustNoErr(err, "r1")
	r2, err := reslashEng.ResolveAuditedJob("job-cheat-2", "sleeper-cell-05", true, 421)
	mustNoErr(err, "r2")
	must(r1.BondSlashed == 3 && r2.BondSlashed == 0, "single-slash lock")

	// 3. Round-3 C3 anti-rehypothecation & sibling lock isolation
	c3, err := NewR4AuditEngine("kairos-c3-room", "kairos-c3-gen")
	mustNoErr(err, "c3")
	mustNoErr(c3.RegisterFounder("inviter-1", 0, 100), "inv1")
	mustNoErr(c3.InvitePeer("inviter-1", "worker-a", 10, 70), "wa")
	c3RehypBlocked := c3.InvitePeer("inviter-1", "worker-b", 10, 40) != nil
	must(c3RehypBlocked, "c3 rehyp")
	mustNoErr(c3.InvitePeer("inviter-1", "worker-c", 10, 30), "wc")
	sa1, err := c3.ResolveAuditedJob("slash-a-1", "worker-a", true, 420)
	mustNoErr(err, "sa1")
	sa2, err := c3.ResolveAuditedJob("slash-a-2", "worker-a", true, 421)
	mustNoErr(err, "sa2")
	must(sa1.BondSlashed == 14 && sa2.BondSlashed == 0 && c3.peers["inviter-1"].Reputation == 86 && c3.peers["inviter-1"].StakedRepLocked == 30, "c3 isolation")

	// 4. 3-hop bidirectional chain
	chain, err := NewR4AuditEngine("kairos-chain-r4", "kairos-genesis-chain")
	mustNoErr(err, "chain")
	mustNoErr(chain.RegisterFounder("n0", 0, 500), "n0")
	for i := 0; i < 7; i++ {
		mustNoErr(chain.InvitePeer(fmt.Sprintf("n%d", i), fmt.Sprintf("n%d", i+1), int64(i+1), 10), "chain invite")
	}
	chainRes, err := chain.ResolveAuditedJob("job-chain-slash", "n3", true, 420)
	mustNoErr(err, "chain slash")
	must(chainRes.PropagatedPeers == 6 && chainRes.BondSlashed == 2, "chain res")
	must(chain.peers["n2"].AuditBoostBps == 1250 && chain.peers["n4"].AuditBoostBps == 1250, "hop1")
	must(chain.peers["n1"].AuditBoostBps == 625 && chain.peers["n5"].AuditBoostBps == 625, "hop2")
	must(chain.peers["n0"].AuditBoostBps == 312 && chain.peers["n6"].AuditBoostBps == 312, "hop3")
	must(chain.peers["n7"].AuditBoostBps == 0, "hop4")

	// 5. Demurrage + INT64_MAX + Round-4 H6 bond checks
	_, _, whaleBurn := applyFlatSybilInvariantDemurrage(600_000, 400_000, 50)
	var sybilBurn int64
	for i := 0; i < 10; i++ {
		_, _, b := applyFlatSybilInvariantDemurrage(60_000, 40_000, 50)
		sybilBurn += b
	}
	_, _, escrowBurn := applyFlatSybilInvariantDemurrage(0, 1_000_000, 50)
	_, _, maxDemBurn := applyFlatSybilInvariantDemurrage(math.MaxInt64, 0, 50)
	must(whaleBurn == 5000 && sybilBurn == 5000 && escrowBurn == 5000 && maxDemBurn == 46116860184273879, "demurrage")

	sampleBond := InviteBond{Inviter: "founder-a", Invitee: "sleeper-b", StakedReputation: 100, CreatedDay: 0, Active: true}
	bondMid227, err := sampleBond.EffectiveStakeWithResidualFloor(227, 90, 365, 2000)
	mustNoErr(err, "d227")
	must(bondMid227 == 60, "mid taper == 60")
	maxBond := InviteBond{Inviter: "f", Invitee: "w", StakedReputation: math.MaxInt64, CreatedDay: 0, Active: true}
	bondI64MaxFloor, err := maxBond.EffectiveStakeWithResidualFloor(420, 90, 365, 2000)
	mustNoErr(err, "max floor")
	must(bondI64MaxFloor == 1844674407370955161, "i64max floor")
	negCreated := InviteBond{Inviter: "f", Invitee: "w", StakedReputation: 100, CreatedDay: -5, Active: true}
	_, negErr := negCreated.EffectiveStakeWithResidualFloor(10, 90, 365, 2000)
	must(negErr != nil, "H6 negative createdDay rejected")
	h6NegTaper, err := sampleBond.EffectiveStakeWithResidualFloor(10, -10, -5, 2000)
	mustNoErr(err, "H6 neg taper")
	must(h6NegTaper == 20, "H6 neg taper == floor")

	// 6. FIFO 65,536 cap
	fifo, err := NewR4AuditEngine("kairos-fifo", "kairos-fifo-gen")
	mustNoErr(err, "fifo")
	mustNoErr(fifo.RegisterFounder("w1", 0, 500), "fifo w1")
	for i := 0; i < MaxResolvedJobs+3; i++ {
		_, err = fifo.ResolveAuditedJob(fmt.Sprintf("j-%d", i), "w1", false, 1)
		mustNoErr(err, "fifo job")
	}
	must(len(fifo.resolvedJobs) == MaxResolvedJobs, "fifo len")

	// 7. Auditor slash
	audEng := NewDefaultR4AuditEngine()
	audRes, err := audEng.ResolveAuditorSlash("job-bad-audit-1", "peer-delta-04")
	mustNoErr(err, "aud slash")
	must(audRes.DebtAdded == 100 && !audRes.E1EligibleAfter, "aud debt")

	// 8. Golden SHA-256 audit sampling vectors
	freshEng := NewDefaultR4AuditEngine()
	bGolden, err := computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581")
	mustNoErr(err, "golden")
	bEp42, err := computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-42")
	mustNoErr(err, "ep42")
	bTrig, err := computeAuditBucket("kairos-r4-mainnet", "kairos-genesis-2026-v1", "job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2")
	mustNoErr(err, "trig")
	shouldGolden, err := freshEng.ShouldAuditJob("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-26581")
	mustNoErr(err, "should golden")
	shouldTrig, err := freshEng.ShouldAuditJob("job-deterministic-001", "peer-alpha-01", "epoch-2026-block-2")
	mustNoErr(err, "should trig")
	must(bGolden == 8147 && bEp42 == 9400 && bTrig == 356 && !shouldGolden && shouldTrig, "golden vectors")
	_, pipeErr := freshEng.ShouldAuditJob("job|inject", "peer-alpha-01", "ep")
	must(pipeErr != nil, "pipe rejected")

	lineagePrefix := eng.peers["peer-alpha-01"].LineageRoot[:16]
	return fmt.Sprintf(
		"{\"sha256_kat_ok\":%t,\"sha256_bucket\":%d,\"sha256_bucket_epoch42\":%d,\"sha256_bucket_trigger\":%d,\"should_audit_golden\":%t,\"should_audit_trigger\":%t,\"founder_lineage_prefix\":\"%s\",\"sleeper_rep_burned\":%d,\"sleeper_debt_added\":%d,\"sleeper_bond_slashed\":%d,\"sleeper_reslash_bond\":%d,\"sleeper_propagated\":%d,\"sleeper_rate_in_debt_bps\":%d,\"sleeper_e1_in_debt\":%t,\"sleeper_recovered_rep\":%d,\"sleeper_recovered_rate_bps\":%d,\"sleeper_recovered_e1\":%t,\"c3_rehypothecation_blocked\":%t,\"c3_inviter_rep_after\":%d,\"c3_inviter_locked_after\":%d,\"chain_propagated\":%d,\"chain_bond_slashed\":%d,\"chain_hop1_boost\":%d,\"chain_hop2_boost\":%d,\"chain_hop3_boost\":%d,\"chain_hop4_boost\":%d,\"demurrage_whale_burn\":%d,\"demurrage_sybil_burn\":%d,\"demurrage_escrow_burn\":%d,\"demurrage_i64max_burn\":%d,\"bond_mid_taper_d227\":%d,\"bond_i64max_floor\":%d,\"fifo_cap_verified\":%d,\"auditor_slash_debt\":%d}",
		sha256KatOk, bGolden, bEp42, bTrig, shouldGolden, shouldTrig, lineagePrefix,
		slash.RepBurned, slash.DebtAdded, slash.BondSlashed, r2.BondSlashed, slash.PropagatedPeers,
		slash.NewAuditRateBps, slash.E1EligibleAfter, eng.peers["sleeper-cell-05"].Reputation,
		pos.NewAuditRateBps, pos.E1EligibleAfter, c3RehypBlocked,
		c3.peers["inviter-1"].Reputation, c3.peers["inviter-1"].StakedRepLocked,
		chainRes.PropagatedPeers, chainRes.BondSlashed,
		chain.peers["n2"].AuditBoostBps, chain.peers["n1"].AuditBoostBps,
		chain.peers["n0"].AuditBoostBps, chain.peers["n7"].AuditBoostBps,
		whaleBurn, sybilBurn, escrowBurn, maxDemBurn, bondMid227, bondI64MaxFloor,
		len(fifo.resolvedJobs), audRes.DebtAdded,
	)
}

func main() {
	out := runConformanceSuite()
	fmt.Fprintf(os.Stderr, "[GO] Kairos R4 Conformance (8/8 PASS) | sha256_bucket=8147 | epoch42=9400 | trigger=356\n")
	fmt.Println(out)
}
