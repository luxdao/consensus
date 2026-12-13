// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"testing"

	"github.com/luxfi/ids"
)

// countByEpoch answers SignerCount per P-chain epoch; every other answer is inert.
type countByEpoch struct {
	answers
	n map[uint64]int
}

func (s countByEpoch) SignerCount(h uint64) int { return s.n[h] }

func shrinkEngine(t *testing.T, live *int, signers map[uint64]int) *Transitive {
	t.Helper()
	e := New(WithParams(params5()), WithStakeWeighting(countByEpoch{n: signers}))
	e.presetK = 21
	e.liveValidatorCount = func() int { return *live }
	tip := ids.GenerateTestID()
	e.consensus.mu.Lock()
	e.consensus.ledger = seedLedger(tip, tip, 1)
	e.consensus.mu.Unlock()
	return e
}

func trackAt(t *testing.T, e *Transitive, epoch uint64) ids.ID {
	t.Helper()
	b := &Block{id: ids.GenerateTestID(), height: 2, pChainHeight: epoch}
	if err := e.consensus.AddBlock(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	return b.id
}

func reclampAt(e *Transitive, id ids.ID) (int, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reclampCommitteeLocked(id)
	return e.consensus.K(), e.consensus.Alpha()
}

func voteAccept(t *testing.T, e *Transitive, id ids.ID, n int) bool {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := e.consensus.ProcessVote(context.Background(), id, ids.GenerateTestNodeID(), true); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := e.consensus.GetBlock(id)
	e.consensus.mu.RLock()
	defer e.consensus.mu.RUnlock()
	return b.accepted
}

// (a) 5 validators, one removed: the committee shrinks to K=4/α=3 and 3 votes accept.
func TestCommitteeShrinksWhenSignerRemoved(t *testing.T) {
	live := 5
	e := shrinkEngine(t, &live, map[uint64]int{10: 5, 20: 4})
	if k, a := reclampAt(e, trackAt(t, e, 10)); k != 5 || a != 4 {
		t.Fatalf("5 signers: got K=%d α=%d want 5/4", k, a)
	}
	if voteAccept(t, e, trackAt(t, e, 10), 3) {
		t.Fatal("3 votes accepted under α=4")
	}
	live = 4
	if k, a := reclampAt(e, trackAt(t, e, 20)); k != 4 || a != 3 {
		t.Fatalf("4 signers: got K=%d α=%d want 4/3", k, a)
	}
	if !voteAccept(t, e, trackAt(t, e, 20), 3) {
		t.Fatal("3 votes must accept once the committee shrinks to K=4/α=3")
	}
}

// (b) The committee never drops below the BFT floor, however few signers remain.
func TestCommitteeNeverShrinksBelowFloor(t *testing.T) {
	live := 1
	e := shrinkEngine(t, &live, map[uint64]int{10: 5, 20: 3, 30: 2, 40: 1})
	reclampAt(e, trackAt(t, e, 10))
	for _, ep := range []uint64{20, 30, 40} {
		if k, a := reclampAt(e, trackAt(t, e, ep)); k != minBFTCommittee || a != 3 {
			t.Fatalf("epoch %d: got K=%d α=%d want floor 4/3", ep, k, a)
		}
	}
}

// (c) Growth after a shrink still tracks the signing set, capped at presetK.
func TestCommitteeRegrowsAfterShrink(t *testing.T) {
	live := 5
	e := shrinkEngine(t, &live, map[uint64]int{10: 5, 20: 4, 30: 7, 40: 40})
	reclampAt(e, trackAt(t, e, 10))
	reclampAt(e, trackAt(t, e, 20))
	if k, a := reclampAt(e, trackAt(t, e, 30)); k != 7 || a != 5 {
		t.Fatalf("7 signers: got K=%d α=%d want 7/5", k, a)
	}
	if k, a := reclampAt(e, trackAt(t, e, 40)); k != 21 || a != 15 {
		t.Fatalf("40 signers: got K=%d α=%d want preset 21/15", k, a)
	}
}

// (d) Two nodes with different live counts derive the same committee, and a stale epoch
// never moves it.
func TestCommitteeDeterministicAcrossLiveCounts(t *testing.T) {
	signers := map[uint64]int{10: 5, 20: 4}
	l1, l2 := 1, 21
	e1, e2 := shrinkEngine(t, &l1, signers), shrinkEngine(t, &l2, signers)
	for _, ep := range []uint64{10, 20} {
		k1, a1 := reclampAt(e1, trackAt(t, e1, ep))
		k2, a2 := reclampAt(e2, trackAt(t, e2, ep))
		if k1 != k2 || a1 != a2 {
			t.Fatalf("epoch %d: node1 %d/%d node2 %d/%d", ep, k1, a1, k2, a2)
		}
	}
	if k, a := reclampAt(e1, trackAt(t, e1, 10)); k != 4 || a != 3 {
		t.Fatalf("stale epoch moved the committee to %d/%d", k, a)
	}
}

// The stake certificate floor is untouched: a shrunken alpha still exceeds two thirds of K.
func TestShrunkAlphaStaysSupermajority(t *testing.T) {
	for n := minBFTCommittee; n <= 30; n++ {
		if k, a, _ := bftCommittee(31, n); 3*a <= 2*k {
			t.Fatalf("n=%d: α=%d not above 2/3 of K=%d", n, a, k)
		}
	}
}
