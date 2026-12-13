// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"testing"
	"time"

	"github.com/luxfi/consensus/core/slashing"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
)

// trackWrapper registers a pending wrapper of the inner block canon at the given height.
func (r *shrinkRig) trackWrapper(canon ids.ID, height uint64) ids.ID {
	blk := newTestBlock(height, ids.Empty, "wrap")
	cb := &Block{id: blk.id, parentID: blk.parentID, height: height, canonicalID: canon, timestamp: blk.timestamp.Unix(), data: blk.bytes}
	_ = r.e.consensus.AddBlock(context.Background(), cb)
	r.e.mu.Lock()
	r.e.pendingBlocks[blk.id] = &PendingBlock{ConsensusBlock: cb, VMBlock: blk, ProposedAt: time.Now()}
	r.e.mu.Unlock()
	return blk.id
}

func (r *shrinkRig) acceptVoted(id ids.ID, i int) bool {
	r.e.mu.RLock()
	defer r.e.mu.RUnlock()
	_, ok := r.e.pendingBlocks[id].acceptVoters[r.vs.ids[i]]
	return ok
}

// A committed reject is permanent: re-gossip of the bytes is not tracked afresh, and an accept
// vote on a fresh tracking leaves the block rejected and off the tips.
func TestCommittedRejectSurvivesRegossip(t *testing.T) {
	r := lightRig(t, 1000)
	blk, id := r.track(0, 2)
	for _, i := range []int{4, 0, 1, 2} {
		r.rejectVote(i, id)
	}
	r.e.processPendingBlocks()
	if blk.RejectCalled() != 1 || r.pending(id) || !r.e.consensus.IsRejected(id) {
		t.Fatalf("reject did not commit (Reject=%d pending=%v)", blk.RejectCalled(), r.pending(id))
	}
	if !r.e.seen(id) {
		t.Fatal("a committed-rejected block must count as seen so its bytes are not re-tracked")
	}
	// A path that still re-tracks it with fresh voter sets.
	r.e.mu.Lock()
	cb, _ := r.e.consensus.GetBlock(id)
	r.e.pendingBlocks[id] = &PendingBlock{ConsensusBlock: cb, VMBlock: blk, ProposedAt: time.Now()}
	r.e.mu.Unlock()
	r.vote(3, id)
	if !r.e.consensus.IsRejected(id) || r.isTip(id) {
		t.Fatalf("an accept vote lifted a committed reject (rejected=%v tip=%v)", r.e.consensus.IsRejected(id), r.isTip(id))
	}
}

// Lifting a reject must not make a block a tip when a child already extends it.
func TestLiftedRejectWithChildIsNotATip(t *testing.T) {
	c := NewChainConsensus(5, 4, 2)
	parent := &Block{id: ids.GenerateTestID(), height: 1}
	child := &Block{id: ids.GenerateTestID(), parentID: parent.id, height: 2}
	_ = c.AddBlock(context.Background(), parent)
	_ = c.AddBlock(context.Background(), child)
	c.SetRejected(parent.id, true)
	c.SetRejected(parent.id, false)
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tips[parent.id] || !c.tips[child.id] {
		t.Fatalf("double tip after lifting a reject under a child: parent=%v child=%v", c.tips[parent.id], c.tips[child.id])
	}
}

func slashingRig(t *testing.T) (*shrinkRig, *slashing.DB) {
	db := slashing.NewDB(time.Minute)
	return newRig(t, 5, func(vs *testValidatorSet, _ *int32) StakeSource { return lightStake{vs, 1000} },
		WithSlashing(slashing.NewDetector(64, 0.5), db)), db
}

// With the detector on, a validator that rejects and accepts the same block ends on the accept
// side only, whichever order its votes arrive in.
func TestDetectorOnRejectAcceptOrderIndependent(t *testing.T) {
	for _, rejectFirst := range []bool{true, false} {
		r, db := slashingRig(t)
		_, id := r.track(0, 2)
		if rejectFirst {
			r.rejectVote(4, id)
			r.vote(4, id)
		} else {
			r.vote(4, id)
			r.rejectVote(4, id)
		}
		for _, i := range []int{0, 1, 2} {
			r.rejectVote(i, id)
		}
		if rec := db.GetRecord(r.vs.ids[4]); rec == nil || len(rec.Evidence) == 0 {
			t.Fatalf("rejectFirst=%v: no evidence recorded", rejectFirst)
		}
		if r.e.consensus.IsRejected(id) || !r.isTip(id) {
			t.Fatalf("rejectFirst=%v: equivocator's reject counted (rejected=%v tip=%v)", rejectFirst, r.e.consensus.IsRejected(id), r.isTip(id))
		}
		if !r.acceptVoted(id, 4) {
			t.Fatalf("rejectFirst=%v: the accept did not count", rejectFirst)
		}
		r.e.mu.RLock()
		_, rej := r.e.pendingBlocks[id].rejectVoters[r.vs.ids[4]]
		r.e.mu.RUnlock()
		if rej {
			t.Fatalf("rejectFirst=%v: equivocator still a reject voter", rejectFirst)
		}
	}
}

// Two wrappers of one inner block voted with the detector on are one decision, not a DoubleVote.
func TestDetectorKeysOnCanonicalBlock(t *testing.T) {
	r, db := slashingRig(t)
	canon := ids.GenerateTestID()
	w1, w2 := r.trackWrapper(canon, 2), r.trackWrapper(canon, 2)
	r.vote(0, w1)
	r.vote(0, w2)
	if rec := db.GetRecord(r.vs.ids[0]); rec != nil && len(rec.Evidence) > 0 {
		t.Fatalf("two wrappers of one inner block recorded as %v", rec.Evidence[0].Type)
	}
	if !r.acceptVoted(w1, 0) || !r.acceptVoted(w2, 0) {
		t.Fatal("accept on a wrapper of an already-voted inner block was dropped")
	}
}

// countSlashRig is a verifier chain with no stake source and the detector on, so the reject
// is decided by the α count alone.
func countSlashRig(t *testing.T) *shrinkRig {
	vs := newTestValidatorSet(5)
	e := NewWithConfig(Config{Params: params5()},
		WithQuorumCert(ids.GenerateTestID(), vs.nodeID(0), vs, &recordingGossiper{}, vs.signerFor(0)),
		WithSlashing(slashing.NewDetector(64, 0.5), slashing.NewDB(time.Minute)))
	e.liveValidatorCount = func() int { return 5 }
	tip := ids.GenerateTestID()
	e.consensus.mu.Lock()
	e.consensus.ledger = seedLedger(tip, tip, 1)
	e.consensus.mu.Unlock()
	return &shrinkRig{e: e, vs: vs, calls: new(int32)}
}

// On an equal-stake chain the equivocator's reject is withdrawn from the consensus count too, so
// the outcome is the same whichever order its votes, and the other three rejects, arrive in.
func TestCountModeDetectorOrderIndependent(t *testing.T) {
	for _, order := range []string{"reject-accept", "accept-reject", "after-alpha"} {
		r := countSlashRig(t)
		blk, id := r.track(0, 2)
		switch order {
		case "reject-accept":
			r.rejectVote(3, id)
			r.vote(3, id)
		case "accept-reject":
			r.vote(3, id)
			r.rejectVote(3, id)
		case "after-alpha": // α rejects first (rejected), then the equivocator's accept
			for _, i := range []int{3, 0, 1} {
				r.rejectVote(i, id)
			}
		}
		for _, i := range []int{0, 1, 2} {
			if order == "after-alpha" && i < 2 {
				continue
			}
			r.rejectVote(i, id)
		}
		if order == "after-alpha" {
			if !r.e.consensus.IsRejected(id) {
				t.Fatal("precondition: α rejects must reject")
			}
			r.vote(3, id)
		}
		r.e.processPendingBlocks()
		if r.e.consensus.IsRejected(id) || !r.isTip(id) || blk.RejectCalled() != 0 {
			t.Fatalf("%s: rejected=%v tip=%v Reject=%d", order, r.e.consensus.IsRejected(id), r.isTip(id), blk.RejectCalled())
		}
	}
}

// A committed-rejected block re-tracked with a fresh tally is dropped, not Reject'd again.
func TestRetrackedRejectNotRejectedTwice(t *testing.T) {
	r := lightRig(t, 1000)
	blk, id := r.track(0, 2)
	for _, i := range []int{4, 0, 1, 2} {
		r.rejectVote(i, id)
	}
	r.e.processPendingBlocks()
	r.e.mu.Lock()
	cb, _ := r.e.consensus.GetBlock(id)
	r.e.pendingBlocks[id] = &PendingBlock{ConsensusBlock: cb, VMBlock: blk, ProposedAt: time.Now()}
	r.e.mu.Unlock()
	for _, i := range []int{4, 0, 1, 2} {
		r.rejectVote(i, id)
	}
	r.e.processPendingBlocks()
	if blk.RejectCalled() != 1 || r.pending(id) {
		t.Fatalf("Reject=%d pending=%v", blk.RejectCalled(), r.pending(id))
	}
}

// Catch-up never re-tracks a committed-rejected block.
func TestCatchupSkipsCommittedReject(t *testing.T) {
	r := lightRig(t, 1000)
	blk, id := r.track(0, 2)
	for _, i := range []int{4, 0, 1, 2} {
		r.rejectVote(i, id)
	}
	r.e.processPendingBlocks()
	rt := &Runtime{Transitive: r.e}
	rt.trackVerifiedForCatchup(context.Background(), blk)
	if r.pending(id) {
		t.Fatal("catch-up re-tracked a committed-rejected block")
	}
}

// A valid cert naming a committed-rejected block finalizes nothing: VM.Accept never follows
// VM.Reject.
func TestCertForCommittedRejectIsNotApplied(t *testing.T) {
	vs := newTestValidatorSet(5)
	chainID := ids.GenerateTestID()
	follower := NewWithConfig(Config{Params: params5()},
		WithQuorumCert(chainID, vs.nodeID(4), vs, &recordingGossiper{}, vs.signerFor(4)))
	if err := follower.Start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = follower.Stop(context.Background()) })
	rt := &Runtime{Transitive: follower, config: NetworkConfig{ChainID: chainID, Logger: log.Noop()}}
	inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
	blk := trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
	follower.consensus.CommitReject(outer)
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 4))
	if blk.AcceptCalled() != 0 {
		t.Fatalf("VM.Accept ran on a rejected block (%d)", blk.AcceptCalled())
	}
	if _, ok := follower.consensus.FinalizedBlockAtHeight(1); ok {
		t.Fatal("a rejected block finalized")
	}
}
