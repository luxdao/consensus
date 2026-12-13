// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/consensus/config"
	"github.com/luxfi/ids"
)

// countByEpoch reports SignerCount per P-chain epoch over an otherwise unit-weight set, and
// counts how often it is asked.
type countByEpoch struct {
	*testValidatorSet
	n     map[uint64]int
	calls *int32
}

func (s countByEpoch) SignerCount(h uint64) int {
	atomic.AddInt32(s.calls, 1)
	return s.n[h]
}

type shrinkRig struct {
	e     *Transitive
	vs    *testValidatorSet
	calls *int32
}

func newShrinkRig(t *testing.T, live int, counts map[uint64]int) *shrinkRig {
	t.Helper()
	vs := newTestValidatorSet(5)
	calls := new(int32)
	src := countByEpoch{testValidatorSet: vs, n: counts, calls: calls}
	e := NewWithConfig(Config{Params: params5()},
		WithQuorumCert(ids.GenerateTestID(), vs.nodeID(0), vs, &recordingGossiper{}, vs.signerFor(0)),
		WithStakeWeighting(src))
	e.presetK = 21
	e.liveValidatorCount = func() int { return live }
	tip := ids.GenerateTestID()
	e.consensus.mu.Lock()
	e.consensus.ledger = seedLedger(tip, tip, 1)
	e.consensus.mu.Unlock()
	return &shrinkRig{e: e, vs: vs, calls: calls}
}

// track registers a pending block whose epoch prefix is epoch.
func (r *shrinkRig) track(epoch uint64, height uint64) (*verifyOnceBlock, ids.ID) {
	blk := newTestBlock(height, ids.Empty, "shrink")
	cb := &Block{id: blk.id, parentID: blk.parentID, height: height, pChainHeight: epoch, timestamp: blk.timestamp.Unix(), data: blk.bytes}
	_ = r.e.consensus.AddBlock(context.Background(), cb)
	r.e.mu.Lock()
	r.e.pendingBlocks[blk.id] = &PendingBlock{ConsensusBlock: cb, VMBlock: blk, ProposedAt: time.Now()}
	r.e.mu.Unlock()
	return blk, blk.id
}

// vote delivers validator i's genuine signed accept for the block through handleVote.
func (r *shrinkRig) vote(i int, id ids.ID) {
	r.e.mu.RLock()
	pos := r.e.blockPositionLockedForTest(r.e.pendingBlocks[id], id)
	r.e.mu.RUnlock()
	r.e.handleVote(r.vs.signedVote(i, pos))
}

func (r *shrinkRig) committee() (int, int) { return r.e.consensus.K(), r.e.consensus.Alpha() }

func (r *shrinkRig) reclampTo(epoch uint64) (int, int) {
	r.e.mu.Lock()
	defer r.e.mu.Unlock()
	r.e.reclampToVerifiedEpochLocked(epoch)
	return r.committee()
}

func (r *shrinkRig) countReached(id ids.ID) bool {
	b, _ := r.e.consensus.GetBlock(id)
	r.e.consensus.mu.RLock()
	defer r.e.consensus.mu.RUnlock()
	return b.accepted
}

// (a) 5 validators, one removed: the committee shrinks to K=4/α=3.
func TestCommitteeShrinksWhenSignerRemoved(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5, 20: 4})
	if k, a := r.reclampTo(10); k != 5 || a != 4 {
		t.Fatalf("5 signers: got K=%d α=%d want 5/4", k, a)
	}
	if k, a := r.reclampTo(20); k != 4 || a != 3 {
		t.Fatalf("4 signers: got K=%d α=%d want 4/3", k, a)
	}
}

// (b) The committee never drops below the BFT floor, however few signers remain.
func TestCommitteeNeverShrinksBelowFloor(t *testing.T) {
	r := newShrinkRig(t, 1, map[uint64]int{10: 5, 20: 3, 30: 2, 40: 1})
	r.reclampTo(10)
	for _, ep := range []uint64{20, 30, 40} {
		if k, a := r.reclampTo(ep); k != minBFTCommittee || a != 3 {
			t.Fatalf("epoch %d: got K=%d α=%d want floor 4/3", ep, k, a)
		}
	}
}

// (c) Growth after a shrink tracks the signing set, capped at the preset.
func TestCommitteeRegrowsAfterShrink(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5, 20: 4, 30: 7, 40: 40})
	r.reclampTo(10)
	r.reclampTo(20)
	if k, a := r.reclampTo(30); k != 7 || a != 5 {
		t.Fatalf("7 signers: got K=%d α=%d want 7/5", k, a)
	}
	if k, a := r.reclampTo(40); k != 21 || a != 15 {
		t.Fatalf("40 signers: got K=%d α=%d want preset 21/15", k, a)
	}
}

// A shrunken alpha stays above two thirds of K at every committee size.
func TestShrunkAlphaStaysSupermajority(t *testing.T) {
	for n := minBFTCommittee; n <= 30; n++ {
		if k, a, _ := bftCommittee(31, n); 3*a <= 2*k {
			t.Fatalf("n=%d: α=%d not above 2/3 of K=%d", n, a, k)
		}
	}
}

// After a shrink, α votes reach the count but TryAccept still demands the stake certificate:
// 3 of 5 equal-stake signers is not above two thirds, so nothing is accepted.
func TestShrunkCountCannotFinalizeWithoutStakeCert(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5, 20: 4})
	blk, id := r.track(20, 2)
	for i := 0; i < 3; i++ {
		r.vote(i, id)
	}
	if k, a := r.committee(); k != 4 || a != 3 {
		t.Fatalf("a verified vote at epoch 20 must shrink the committee to 4/3, got %d/%d", k, a)
	}
	if !r.countReached(id) {
		t.Fatal("3 votes must reach the shrunken α count")
	}
	if err := r.e.TryAccept(context.Background(), id); !errors.Is(err, ErrNoVerifiedQC) {
		t.Fatalf("count without a ⅔ stake cert must give ErrNoVerifiedQC, got %v", err)
	}
	if blk.AcceptCalled() != 0 {
		t.Fatal("VM.Accept called on a count-only quorum")
	}
}

// The committee epoch comes only from a verified vote: a forged vote and TryAccept do not move it.
func TestCommitteeEpochNeedsAVerifiedVote(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5, 20: 4})
	_, id := r.track(20, 2)
	r.e.handleVote(Vote{BlockID: id, NodeID: r.vs.nodeID(1), Accept: true, Signature: []byte("forged")})
	_ = r.e.TryAccept(context.Background(), id)
	if k, a := r.committee(); k != 5 || a != 4 {
		t.Fatalf("an unverified vote or TryAccept moved the committee to %d/%d", k, a)
	}
	r.vote(1, id)
	if k, a := r.committee(); k != 4 || a != 3 {
		t.Fatalf("a verified vote must apply the epoch's committee, got %d/%d", k, a)
	}
}

// An unresolved set at an epoch changes neither the committee nor the applied epoch.
func TestUnresolvedEpochDoesNotAdvanceCommitteeEpoch(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5, 30: 0, 40: 4})
	r.reclampTo(10)
	if k, a := r.reclampTo(30); k != 5 || a != 4 {
		t.Fatalf("unresolved epoch moved the committee to %d/%d", k, a)
	}
	if r.e.committeeEpoch != 10 {
		t.Fatalf("unresolved epoch advanced committeeEpoch to %d", r.e.committeeEpoch)
	}
	if k, _ := r.reclampTo(40); k != 4 {
		t.Fatalf("a later resolved epoch must still apply, got K=%d", k)
	}
}

// Two nodes that see the same verified blocks in opposite orders, and different live counts,
// end on the same committee.
func TestCommitteeIndependentOfArrivalOrder(t *testing.T) {
	counts := map[uint64]int{10: 5, 20: 4}
	r1, r2 := newShrinkRig(t, 1, counts), newShrinkRig(t, 21, counts)
	_, a1 := r1.track(10, 2)
	_, b1 := r1.track(20, 2)
	_, a2 := r2.track(10, 2)
	_, b2 := r2.track(20, 2)
	r1.vote(1, a1)
	r1.vote(2, b1)
	r2.vote(1, b2)
	r2.vote(2, a2)
	k1, al1 := r1.committee()
	k2, al2 := r2.committee()
	if k1 != k2 || al1 != al2 || k1 != 4 {
		t.Fatalf("order-dependent committee: %d/%d vs %d/%d", k1, al1, k2, al2)
	}
}

// Re-reading the signing set is skipped when the epoch is the one already applied.
func TestSameEpochDoesNotRereadTheSet(t *testing.T) {
	r := newShrinkRig(t, 5, map[uint64]int{10: 5})
	r.reclampTo(10)
	before := atomic.LoadInt32(r.calls)
	r.reclampTo(10)
	if atomic.LoadInt32(r.calls) != before {
		t.Fatal("SignerCount re-read for an epoch already applied")
	}
}

// A configured preset quorum is kept when the signing set fits the preset committee.
func TestPresetAlphaKeptWhenSetFits(t *testing.T) {
	vs := newTestValidatorSet(5)
	src := countByEpoch{testValidatorSet: vs, n: map[uint64]int{10: 30}, calls: new(int32)}
	p := config.Parameters{K: 21, AlphaPreference: 16, AlphaConfidence: 16, Beta: 2}
	e := NewWithConfig(Config{Params: p},
		WithQuorumCert(ids.GenerateTestID(), vs.nodeID(0), vs, &recordingGossiper{}, vs.signerFor(0)),
		WithStakeWeighting(src))
	e.presetK = 21
	e.liveValidatorCount = func() int { return 30 }
	tip := ids.GenerateTestID()
	e.consensus.mu.Lock()
	e.consensus.ledger = seedLedger(tip, tip, 1)
	e.consensus.mu.Unlock()
	e.consensus.Reclamp(7, 5)
	e.mu.Lock()
	e.reclampToVerifiedEpochLocked(10)
	e.mu.Unlock()
	if e.consensus.K() != 21 || e.consensus.Alpha() != 16 {
		t.Fatalf("preset overridden: got %d/%d want 21/16", e.consensus.K(), e.consensus.Alpha())
	}
}

// A count-reached rejection commits only when the rejecting stake leaves no ⅔ certificate.
func TestRejectNeedsStakeToMakeCertUnreachable(t *testing.T) {
	light := []ids.NodeID{ids.GenerateTestNodeID(), ids.GenerateTestNodeID(), ids.GenerateTestNodeID()}
	heavy := []ids.NodeID{ids.GenerateTestNodeID(), ids.GenerateTestNodeID()}
	w := map[ids.NodeID]uint64{heavy[0]: 100, heavy[1]: 100}
	for _, n := range light {
		w[n] = 1
	}
	src := answers{weight: w, signerStake: 203, signers: 5, carried: 203}
	e := NewWithConfig(Config{Params: params5()}, WithStakeWeighting(src))
	mk := func(voters ...ids.NodeID) *PendingBlock {
		p := &PendingBlock{rejectVoters: map[ids.NodeID]struct{}{}}
		for _, v := range voters {
			p.rejectVoters[v] = struct{}{}
		}
		return p
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.rejectFinalLocked(mk(light...)) {
		t.Fatal("3 light rejecters committed a rejection while 200/203 stake can still certify")
	}
	if !e.rejectFinalLocked(mk(heavy[0], heavy[1])) {
		t.Fatal("200/203 rejecting stake must commit the rejection")
	}
}

// Two aliases that both reached the α count are not committed; the walk picks the lowest id
// regardless of map order, and a ledger-committed alias always wins.
func TestWrapperByCanonicalPrefersCommittedThenLowestID(t *testing.T) {
	canon := ids.GenerateTestID()
	lo, hi := ids.GenerateTestID(), ids.GenerateTestID()
	if lo.Compare(hi) > 0 {
		lo, hi = hi, lo
	}
	mk := func(committed bool) *Block {
		return &Block{height: 5, canonicalID: canon, accepted: true, committed: committed}
	}
	for i := 0; i < 50; i++ {
		got, ok := blocksAncestry{blocks: map[ids.ID]*Block{hi: mk(false), lo: mk(false)}}.WrapperByCanonical(canon, 5)
		if !ok || got != lo {
			t.Fatalf("count-accepted aliases: got %s want lowest %s", got, lo)
		}
		got, ok = blocksAncestry{blocks: map[ids.ID]*Block{hi: mk(true), lo: mk(false)}}.WrapperByCanonical(canon, 5)
		if !ok || got != hi {
			t.Fatalf("committed alias must win: got %s want %s", got, hi)
		}
	}
}
