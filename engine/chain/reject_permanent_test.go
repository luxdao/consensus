// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"testing"
	"time"

	"github.com/luxfi/consensus/core/slashing"
	"github.com/luxfi/ids"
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
