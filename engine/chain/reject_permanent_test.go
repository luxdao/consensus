// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/consensus/core/slashing"
	"github.com/luxfi/consensus/engine/chain/block"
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
	rt.trackVerifiedForCatchup(context.Background(), blk, nil)
	if r.pending(id) {
		t.Fatal("catch-up re-tracked a committed-rejected block")
	}
}

// certRig is a verifier chain with the detector off, for driving certs through the live and
// catch-up lanes.
func certRig(t *testing.T) (*Runtime, *testValidatorSet, ids.ID) {
	t.Helper()
	vs := newTestValidatorSet(5)
	chainID := ids.GenerateTestID()
	follower := NewWithConfig(Config{Params: params5()},
		WithQuorumCert(chainID, vs.nodeID(4), vs, &recordingGossiper{}, vs.signerFor(4)))
	if err := follower.Start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = follower.Stop(context.Background()) })
	return &Runtime{Transitive: follower, config: NetworkConfig{ChainID: chainID, Logger: log.Noop()}}, vs, chainID
}

func overrides(rt *Runtime) uint64 {
	return rt.Transitive.Stats()["reject_overrides"].(uint64)
}

// Live lane: a verified ⅔ cert overrides the node's own committed reject; the block is accepted
// once and finalizes. A sub-quorum cert never overrides.
func TestVerifiedCertOverridesCommittedRejectLive(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
	blk := trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
	e.consensus.CommitReject(outer)

	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 2)) {
		t.Fatal("a sub-quorum cert finalized")
	}
	if !e.consensus.RejectCommitted(outer) || overrides(rt) != 0 || blk.AcceptCalled() != 0 {
		t.Fatalf("a sub-quorum cert overrode (committed=%v overrides=%d accept=%d)",
			e.consensus.RejectCommitted(outer), overrides(rt), blk.AcceptCalled())
	}

	if !rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 4)) {
		t.Fatal("a verified cert did not finalize the locally rejected block")
	}
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 4))
	if blk.AcceptCalled() != 1 || blk.RejectCalled() != 0 || overrides(rt) != 1 {
		t.Fatalf("accept=%d reject=%d overrides=%d, want 1/0/1", blk.AcceptCalled(), blk.RejectCalled(), overrides(rt))
	}
	if got, ok := e.consensus.FinalizedBlockAtHeight(1); !ok || got != inner {
		t.Fatalf("height 1 finalized to (%s,%v), want %s", got, ok, inner)
	}
}

// A committed-rejected block is seen until a verified cert for it arrives; after the override its
// re-gossiped bytes are tracked again.
func TestSeenFollowsRejectOverride(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
	e.consensus.CommitReject(outer)
	e.mu.Lock()
	delete(e.pendingBlocks, outer)
	e.mu.Unlock()
	if !e.seen(outer) {
		t.Fatal("a committed-rejected block must be seen")
	}
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 4))
	if e.seen(outer) || overrides(rt) != 1 {
		t.Fatalf("after a verified cert: seen=%v overrides=%d", e.seen(outer), overrides(rt))
	}
}

// Catch-up lane: the block is tracked again only with a verifying cert, then finalizes once.
func TestVerifiedCertOverridesCommittedRejectCatchup(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	id := ids.GenerateTestID()
	blk := &verifyOnceBlock{id: id, height: 1, timestamp: time.Now(), bytes: id[:]}
	cb := &Block{id: id, height: 1}
	_ = e.consensus.AddBlock(context.Background(), cb)
	e.consensus.CommitReject(id)

	bad := canonicalCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, 0, 2)
	rt.trackVerifiedForCatchup(context.Background(), blk, bad)
	e.mu.RLock()
	_, tracked := e.pendingBlocks[id]
	e.mu.RUnlock()
	if tracked || !e.consensus.RejectCommitted(id) || overrides(rt) != 0 {
		t.Fatalf("an unverified cert re-tracked the block (tracked=%v overrides=%d)", tracked, overrides(rt))
	}

	good := canonicalCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, 0, 4)
	rt.trackVerifiedForCatchup(context.Background(), blk, good)
	e.mu.RLock()
	_, tracked = e.pendingBlocks[id]
	e.mu.RUnlock()
	if !tracked {
		t.Fatal("a verifying cert did not re-track the block")
	}
	if !rt.HandleIncomingCert(good) {
		t.Fatal("the verified cert did not finalize the re-tracked block")
	}
	if blk.AcceptCalled() != 1 || blk.RejectCalled() != 0 || overrides(rt) != 1 {
		t.Fatalf("accept=%d reject=%d overrides=%d, want 1/0/1", blk.AcceptCalled(), blk.RejectCalled(), overrides(rt))
	}
}

// Count mode: an accept that lifts a reject between classification and commit is not lost.
func TestCountModeLiftBeforeCommitSkipsReject(t *testing.T) {
	r := countSlashRig(t)
	blk, id := r.track(0, 2)
	for _, i := range []int{3, 0, 1, 2} {
		r.rejectVote(i, id)
	}
	if !r.e.consensus.IsRejected(id) {
		t.Fatal("precondition: α rejects must reject")
	}
	actions := []blockAction{{blockID: id, vmBlock: blk}} // classified rejected
	r.vote(3, id)                                         // the equivocator's accept lifts it
	r.e.commitRejects(actions)
	if blk.RejectCalled() != 0 || !r.pending(id) || r.e.consensus.RejectCommitted(id) {
		t.Fatalf("a lifted reject was committed (Reject=%d pending=%v)", blk.RejectCalled(), r.pending(id))
	}
}

// With α+1 rejects, withdrawing one leaves α: the block stays rejected.
func TestUnvoteRejectAlphaBoundary(t *testing.T) {
	c := NewChainConsensus(5, 4, 2)
	b := &Block{id: ids.GenerateTestID(), height: 1}
	_ = c.AddBlock(context.Background(), b)
	voters := make([]ids.NodeID, 5)
	for i := range voters {
		voters[i] = ids.GenerateTestNodeID()
		_ = c.ProcessVote(context.Background(), b.id, voters[i], false)
	}
	c.UnvoteReject(b.id, voters[0])
	if !c.IsRejected(b.id) {
		t.Fatal("α rejects remain, the block must stay rejected")
	}
	c.UnvoteReject(b.id, voters[1])
	if c.IsRejected(b.id) {
		t.Fatal("below α the count-mode reject must lift")
	}
}

// UnvoteReject never lifts a committed reject, a stake-decided reject or a committed block.
func TestUnvoteRejectLeavesDecidedRejects(t *testing.T) {
	voter := ids.GenerateTestNodeID()
	mk := func(c *ChainConsensus) *Block {
		b := &Block{id: ids.GenerateTestID(), height: 1}
		_ = c.AddBlock(context.Background(), b)
		_ = c.ProcessVote(context.Background(), b.id, voter, false)
		return b
	}
	c := NewChainConsensus(5, 4, 2)
	b := mk(c)
	b.rejected = true
	c.CommitReject(b.id)
	c.UnvoteReject(b.id, voter)
	if !c.IsRejected(b.id) {
		t.Fatal("a committed reject was lifted")
	}
	c = NewChainConsensus(5, 4, 2)
	c.SetStakeRejects(true)
	b = mk(c)
	c.SetRejected(b.id, true)
	c.UnvoteReject(b.id, voter)
	if !c.IsRejected(b.id) {
		t.Fatal("a stake-decided reject was lifted by the count path")
	}
	c = NewChainConsensus(5, 4, 2)
	b = mk(c)
	b.rejected, b.committed = true, true
	c.UnvoteReject(b.id, voter)
	if !b.rejected {
		t.Fatal("a ledger-committed block was touched")
	}
}

// The finalizer itself honors a verified certificate assembled from live votes: a block this node
// rejected locally finalizes once ⅔ of signers accept it.
func TestAssembledCertOverridesCommittedReject(t *testing.T) {
	rt, vs, _ := certRig(t)
	e := rt.Transitive
	inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
	blk := trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
	e.consensus.CommitReject(outer)
	e.mu.RLock()
	pos := e.blockPositionLockedForTest(e.pendingBlocks[outer], outer)
	e.mu.RUnlock()
	for i := 0; i < 4; i++ {
		e.handleVote(vs.signedVote(i, pos))
	}
	if blk.AcceptCalled() != 1 || overrides(rt) != 1 {
		t.Fatalf("accept=%d overrides=%d, want 1/1", blk.AcceptCalled(), overrides(rt))
	}
}

// A cert whose outer id was re-pointed at the rejected block R, signed over another block, never
// overrides R's reject (the outer id is the one part of a position no signature covers).
func TestRepointedCertDoesNotOverrideLive(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	innerR, outerR := ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, outerR, ids.Empty, innerR, ids.Empty, 1, 0)
	e.consensus.CommitReject(outerR)
	e.mu.Lock()
	delete(e.pendingBlocks, outerR)
	e.mu.Unlock()
	for _, c := range []struct {
		name   string
		inner  ids.ID
		height uint64
	}{{"other canonical, other height", ids.GenerateTestID(), 7}, {"other canonical, same height", ids.GenerateTestID(), 1}} {
		rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outerR, ids.Empty, c.inner, ids.Empty, c.height, 0, 4))
		if overrides(rt) != 0 || !e.consensus.RejectCommitted(outerR) {
			t.Fatalf("%s: a re-pointed cert overrode the reject", c.name)
		}
	}
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, outerR, ids.Empty, innerR, ids.Empty, 2, 0, 4))
	if overrides(rt) != 0 {
		t.Fatal("right canonical at the wrong height overrode the reject")
	}
}

func TestRepointedCertDoesNotOverrideCatchup(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	id := ids.GenerateTestID()
	blk := &verifyOnceBlock{id: id, height: 1, timestamp: time.Now(), bytes: id[:]}
	_ = e.consensus.AddBlock(context.Background(), &Block{id: id, height: 1})
	e.consensus.CommitReject(id)
	for _, forged := range [][]byte{
		canonicalCert(t, vs, chainID, id, ids.Empty, ids.GenerateTestID(), ids.Empty, 9, 0, 4),
		canonicalCert(t, vs, chainID, id, ids.Empty, ids.GenerateTestID(), ids.Empty, 1, 0, 4),
		canonicalCert(t, vs, chainID, ids.GenerateTestID(), ids.Empty, id, ids.Empty, 1, 0, 4),
	} {
		rt.trackVerifiedForCatchup(context.Background(), blk, forged)
		e.mu.RLock()
		_, tracked := e.pendingBlocks[id]
		e.mu.RUnlock()
		if tracked || overrides(rt) != 0 || !e.consensus.RejectCommitted(id) {
			t.Fatalf("a re-pointed cert re-tracked or overrode (tracked=%v overrides=%d)", tracked, overrides(rt))
		}
	}
}

// A forged override cannot reopen a committed reject, so the block is never Reject'd twice.
func TestForgedOverrideDoesNotDoubleReject(t *testing.T) {
	r := countSlashRig(t)
	rt := &Runtime{Transitive: r.e, config: NetworkConfig{ChainID: r.e.chainID, Logger: log.Noop()}}
	blk, id := r.track(0, 2)
	for _, i := range []int{0, 1, 2, 3} {
		r.rejectVote(i, id)
	}
	r.e.processPendingBlocks()
	forged := canonicalCert(t, r.vs, r.e.chainID, id, ids.Empty, ids.GenerateTestID(), ids.Empty, 9, 0, 4)
	rt.trackVerifiedForCatchup(context.Background(), blk, forged)
	r.e.processPendingBlocks()
	if blk.RejectCalled() != 1 || r.pending(id) {
		t.Fatalf("Reject=%d pending=%v", blk.RejectCalled(), r.pending(id))
	}
}

// commitRejects and a verified cert finalizing the same block never both act on it: the block is
// Accept'd (never after a Reject) or Reject'd, and the ledger and VM agree.
func TestCommitRejectsRacesCertFinalize(t *testing.T) {
	for it := 0; it < 300; it++ {
		rt, vs, chainID := certRig(t)
		e := rt.Transitive
		inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
		blk := trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
		e.consensus.mu.Lock()
		e.consensus.blocks[outer].rejected = true
		e.consensus.mu.Unlock()
		cert := canonicalCert(t, vs, chainID, outer, ids.Empty, inner, ids.Empty, 1, 0, 4)
		done := make(chan struct{}, 2)
		go func() { e.commitRejects([]blockAction{{blockID: outer, vmBlock: blk}}); done <- struct{}{} }()
		go func() { rt.HandleIncomingCert(cert); done <- struct{}{} }()
		<-done
		<-done
		_, fin := e.consensus.FinalizedBlockAtHeight(1)
		if blk.AcceptCalled() > 0 && blk.RejectCalled() > 0 {
			t.Fatalf("iteration %d: Accept after Reject on one object", it)
		}
		if fin && blk.AcceptCalled() == 0 {
			t.Fatalf("iteration %d: ledger final without VM.Accept", it)
		}
		_ = e.Stop(context.Background())
	}
}

// ClearReject returns the block to a clean, trackable state.
func TestClearRejectRestoresState(t *testing.T) {
	c := NewChainConsensus(5, 4, 2)
	b := &Block{id: ids.GenerateTestID(), height: 1}
	_ = c.AddBlock(context.Background(), b)
	for i := 0; i < 4; i++ {
		_ = c.ProcessVote(context.Background(), b.id, ids.GenerateTestNodeID(), false)
	}
	c.CommitReject(b.id)
	if !c.ClearReject(b.id) {
		t.Fatal("a committed reject was not cleared")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if b.rejected || b.rejectFinal || len(b.rejectVoters) != 0 || !c.tips[b.id] {
		t.Fatalf("rejected=%v final=%v voters=%d tip=%v", b.rejected, b.rejectFinal, len(b.rejectVoters), c.tips[b.id])
	}
}

// finalBlock is a VM block whose Accept fails once it was Reject'd: a VM whose Reject is final.
type finalBlock struct {
	*verifyOnceBlock
}

func (b finalBlock) Accept(ctx context.Context) error {
	if b.RejectCalled() > 0 {
		return errors.New("rejected block cannot be accepted")
	}
	return b.verifyOnceBlock.Accept(ctx)
}

type finalVM struct {
	*verifyOnceVM
	held, parsed block.Block
}

func (v finalVM) GetBlock(context.Context, ids.ID) (block.Block, error) { return v.held, nil }
func (v finalVM) ParseBlock(context.Context, []byte) (block.Block, error) {
	return v.parsed, nil
}
func (v finalVM) SetPreference(context.Context, ids.ID) error { return nil }

// Catch-up never reuses the VM's old object for a block this node rejected: a VM whose Reject is
// final would fail its Accept and halt the height. The freshly parsed copy is accepted instead.
func TestCatchupOverrideUsesFreshObject(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	id := ids.GenerateTestID()
	mk := func() *verifyOnceBlock {
		return &verifyOnceBlock{id: id, height: 1, timestamp: time.Now(), bytes: id[:]}
	}
	old, fresh := mk(), mk()
	_ = old.Reject(context.Background())
	_ = e.consensus.AddBlock(context.Background(), &Block{id: id, height: 1})
	e.consensus.CommitReject(id)
	rt.config.VM = finalVM{verifyOnceVM: &verifyOnceVM{}, held: finalBlock{old}, parsed: finalBlock{fresh}}
	cert := canonicalCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, 0, 4)
	if err := rt.AcceptCatchupBlock(context.Background(), id[:], cert); err != nil {
		t.Fatalf("catch-up of an overridden block failed: %v", err)
	}
	if old.AcceptCalled() != 0 || fresh.AcceptCalled() != 1 || overrides(rt) != 1 {
		t.Fatalf("old accept=%d fresh accept=%d overrides=%d, want 0/1/1", old.AcceptCalled(), fresh.AcceptCalled(), overrides(rt))
	}
}

// A block a verified cert is finalizing is never Reject'd.
func TestCommitRejectsSkipsFinalizingBlock(t *testing.T) {
	rt, _, _ := certRig(t)
	e := rt.Transitive
	inner, outer := ids.GenerateTestID(), ids.GenerateTestID()
	blk := trackEnvelope(rt, outer, ids.Empty, inner, ids.Empty, 1, 0)
	e.consensus.mu.Lock()
	e.consensus.blocks[outer].rejected = true
	e.consensus.mu.Unlock()
	e.mu.Lock()
	e.pendingBlocks[outer].finalizing = true
	e.mu.Unlock()
	e.commitRejects([]blockAction{{blockID: outer, vmBlock: blk}})
	if blk.RejectCalled() != 0 || e.consensus.RejectCommitted(outer) {
		t.Fatalf("a finalizing block was Reject'd (Reject=%d)", blk.RejectCalled())
	}
}

// rootCert is a quorum cert over a position that carries validator-set root root.
func rootCert(t *testing.T, vs *testValidatorSet, chainID, outer, parentOuter, inner, parentInner ids.ID, h uint64, root ids.ID, n int) []byte {
	t.Helper()
	pos := VotePosition{ChainID: chainID, Height: h, BlockID: outer, ParentID: parentOuter,
		CanonicalID: inner, ParentCanonicalID: parentInner, ValidatorSetRoot: root}
	votes := make([]SignedVote, 0, n)
	for i := 0; i < n; i++ {
		votes = append(votes, SignedVote{NodeID: vs.nodeID(i), Accept: true, Signature: vs.sign(i, pos)})
	}
	c, err := AssembleQuorumCert(pos, Quasar, uint32(n), votes)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.MarshalBinary()
	return b
}

// rootRig is a verifier chain whose validator-set root is root at epoch atEpoch and unrelated
// at every other epoch.
func rootRig(t *testing.T, root ids.ID, atEpoch uint64) (*Runtime, *testValidatorSet, ids.ID) {
	vs := newTestValidatorSet(5)
	chainID := ids.GenerateTestID()
	other := ids.GenerateTestID()
	e := NewWithConfig(Config{Params: params5()},
		WithQuorumCert(chainID, vs.nodeID(4), vs, &recordingGossiper{}, vs.signerFor(4)),
		WithValidatorSetRoot(ValidatorSetRootFunc(func(h uint64) ids.ID {
			if h == atEpoch {
				return root
			}
			return other
		})))
	if err := e.Start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Stop(context.Background()) })
	return &Runtime{Transitive: e, config: NetworkConfig{ChainID: chainID, Logger: log.Noop()}}, vs, chainID
}

// The override requires the cert's validator-set root to be the rejected block's, read at the
// block's own (non-zero) epoch. Live lane.
func TestOverrideNeedsSetRootLive(t *testing.T) {
	root := ids.GenerateTestID()
	rt, vs, chainID := rootRig(t, root, 5)
	e := rt.Transitive
	id := ids.GenerateTestID()
	_ = e.consensus.AddBlock(context.Background(), &Block{id: id, height: 1, pChainHeight: 5})
	e.consensus.CommitReject(id)
	if _, _, epoch, ok := e.consensus.RejectedInfo(id); !ok || epoch != 5 {
		t.Fatalf("RejectedInfo epoch=%d ok=%v, want 5", epoch, ok)
	}
	rt.HandleIncomingCert(rootCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, ids.GenerateTestID(), 4))
	if overrides(rt) != 0 {
		t.Fatal("a wrong set-root overrode")
	}
	rt.HandleIncomingCert(rootCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, root, 4))
	if overrides(rt) != 1 {
		t.Fatal("the right set-root, at the block's epoch, did not override")
	}
}

// Catch-up lane, same rule.
func TestOverrideNeedsSetRootCatchup(t *testing.T) {
	root := ids.GenerateTestID()
	rt, vs, chainID := rootRig(t, root, 5)
	e := rt.Transitive
	id := ids.GenerateTestID()
	blk := &verifyOnceBlock{id: id, height: 1, timestamp: time.Now(), bytes: id[:]}
	_ = e.consensus.AddBlock(context.Background(), &Block{id: id, height: 1, pChainHeight: 5})
	e.consensus.CommitReject(id)
	rt.trackVerifiedForCatchup(context.Background(), blk, rootCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, ids.GenerateTestID(), 4))
	if overrides(rt) != 0 {
		t.Fatal("catch-up: a wrong set-root overrode")
	}
	rt.trackVerifiedForCatchup(context.Background(), blk, rootCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, root, 4))
	if overrides(rt) != 1 {
		t.Fatal("catch-up: the right set-root did not override")
	}
}

// CommitReject takes the block off the build tips.
func TestCommitRejectDropsTip(t *testing.T) {
	c := NewChainConsensus(5, 4, 2)
	b := &Block{id: ids.GenerateTestID(), height: 1}
	_ = c.AddBlock(context.Background(), b)
	c.CommitReject(b.id)
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.tips[b.id] {
		t.Fatal("a committed-rejected block stayed a build tip")
	}
}

// A live cert clears the reject before the catch-up block arrives; the VM's old (Reject'd)
// object is still not reused.
func TestLiveThenCatchupUsesFreshObject(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	id := ids.GenerateTestID()
	mk := func() *verifyOnceBlock {
		return &verifyOnceBlock{id: id, height: 1, timestamp: time.Now(), bytes: id[:]}
	}
	old, fresh := mk(), mk()
	_ = old.Reject(context.Background())
	_ = e.consensus.AddBlock(context.Background(), &Block{id: id, height: 1})
	e.consensus.CommitReject(id)
	rt.config.VM = finalVM{verifyOnceVM: &verifyOnceVM{}, held: finalBlock{old}, parsed: finalBlock{fresh}}
	cert := canonicalCert(t, vs, chainID, id, ids.Empty, id, ids.Empty, 1, 0, 4)
	rt.HandleIncomingCert(cert)
	if e.consensus.RejectCommitted(id) {
		t.Fatal("precondition: the live cert must have cleared the reject")
	}
	if err := rt.AcceptCatchupBlock(context.Background(), id[:], cert); err != nil {
		t.Fatalf("catch-up failed: %v", err)
	}
	if old.AcceptCalled() != 0 || fresh.AcceptCalled() != 1 {
		t.Fatalf("old accept=%d fresh accept=%d, want 0/1", old.AcceptCalled(), fresh.AcceptCalled())
	}
}

// ancestorRig tracks G (finalized) -> A -> C and commits a reject for A.
func ancestorRig(t *testing.T) (rt *Runtime, vs *testValidatorSet, chainID ids.ID, a, c *verifyOnceBlock, ids6 [6]ids.ID) {
	rt, vs, chainID = certRig(t)
	e := rt.Transitive
	iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
	iA, oA, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
	if !rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4)) {
		t.Fatal("seed cert did not finalize")
	}
	a = trackEnvelope(rt, oA, oG, iA, iG, 2, 0)
	c = trackEnvelope(rt, oC, oA, iC, iA, 3, 0)
	e.consensus.mu.Lock()
	e.consensus.blocks[oA].rejected = true
	e.consensus.mu.Unlock()
	e.commitRejects([]blockAction{{blockID: oA, vmBlock: a}})
	return rt, vs, chainID, a, c, [6]ids.ID{oA, iA, oC, iC, oG, iG}
}

// A cert for a child of a committed-rejected ancestor never folds the ancestor into the ledger
// without a VM.Accept: finalize defers, the ancestor is fetched, and the claim on the child is
// released.
func TestCertDefersOnRejectedAncestor(t *testing.T) {
	rt, vs, chainID, a, c, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC := id[0], id[1], id[2], id[3]
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)) {
		t.Fatal("finalized a child over a rejected ancestor")
	}
	if _, ok := e.consensus.FinalizedBlockAtHeight(2); ok {
		t.Fatal("the ledger folded a rejected ancestor")
	}
	if a.AcceptCalled() != 0 || c.AcceptCalled() != 0 {
		t.Fatalf("accepts on a rejected branch: A=%d C=%d", a.AcceptCalled(), c.AcceptCalled())
	}
	e.mu.RLock()
	claimed := e.pendingBlocks[oC].finalizing
	e.mu.RUnlock()
	if claimed {
		t.Fatal("a failed finalize kept its claim")
	}
	// The claim is released, so the child can still be rejected.
	e.consensus.mu.Lock()
	e.consensus.blocks[oC].rejected = true
	e.consensus.mu.Unlock()
	e.commitRejects([]blockAction{{blockID: oC, vmBlock: c}})
	if c.RejectCalled() != 1 {
		t.Fatalf("a released block could not be rejected (Reject=%d)", c.RejectCalled())
	}
}

// acceptHook runs fn inside VM.Accept, where a concurrent reject committer would strike.
type acceptHook struct {
	*verifyOnceBlock
	fn func()
}

func (h acceptHook) Accept(ctx context.Context) error {
	h.fn()
	return h.verifyOnceBlock.Accept(ctx)
}

// A reject committed while a verified cert is finalizing the block (or its pending ancestor)
// never reaches VM.Reject. Deterministic: the committer runs inside VM.Accept.
func TestRejectCommitterCannotStrikeDuringFinalize(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
	iA, oA, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
	if !rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4)) {
		t.Fatal("seed cert did not finalize")
	}
	a := trackEnvelope(rt, oA, oG, iA, iG, 2, 0)
	c := trackEnvelope(rt, oC, oA, iC, iA, 3, 0)
	for _, id := range []ids.ID{oA, oC} {
		e.consensus.mu.Lock()
		e.consensus.blocks[id].rejected = true
		e.consensus.mu.Unlock()
	}
	strike := func() {
		e.commitRejects([]blockAction{{blockID: oA, vmBlock: a}, {blockID: oC, vmBlock: c}})
	}
	e.mu.Lock()
	e.pendingBlocks[oA].VMBlock = acceptHook{a, strike}
	e.pendingBlocks[oC].VMBlock = acceptHook{c, strike}
	e.mu.Unlock()
	if !rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)) {
		t.Fatal("the cert did not finalize")
	}
	if a.RejectCalled() != 0 || c.RejectCalled() != 0 || a.AcceptCalled() != 1 || c.AcceptCalled() != 1 {
		t.Fatalf("A acc/rej=%d/%d C acc/rej=%d/%d, want 1/0 each", a.AcceptCalled(), a.RejectCalled(), c.AcceptCalled(), c.RejectCalled())
	}
}

// A reject committed for a pending ancestor races a cert for its child: the ancestor is either
// Accept'd by the cert or deferred, never both Reject'd and folded into the ledger.
func TestAncestorRejectRacesChildCert(t *testing.T) {
	for it := 0; it < 300; it++ {
		rt, vs, chainID := certRig(t)
		e := rt.Transitive
		iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
		iA, oA, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
		trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
		rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4))
		a := trackEnvelope(rt, oA, oG, iA, iG, 2, 0)
		trackEnvelope(rt, oC, oA, iC, iA, 3, 0)
		e.consensus.mu.Lock()
		e.consensus.blocks[oA].rejected = true
		e.consensus.mu.Unlock()
		cert := canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)
		done := make(chan struct{}, 2)
		go func() { e.commitRejects([]blockAction{{blockID: oA, vmBlock: a}}); done <- struct{}{} }()
		go func() { rt.HandleIncomingCert(cert); done <- struct{}{} }()
		<-done
		<-done
		_, fin := e.consensus.FinalizedBlockAtHeight(2)
		if a.AcceptCalled() > 0 && a.RejectCalled() > 0 {
			t.Fatalf("iteration %d: Accept after Reject on one object", it)
		}
		if fin && a.AcceptCalled() == 0 {
			t.Fatalf("iteration %d: ledger final without VM.Accept", it)
		}
		_ = e.Stop(context.Background())
	}
}

// A finalize that fails after the claim (a missing ancestor in the ledger fold) releases it, so
// the block can still be rejected.
func TestFailedFinalizeReleasesClaim(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
	if !rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4)) {
		t.Fatal("seed cert did not finalize")
	}
	iX, oX, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	c := trackEnvelope(rt, oC, oX, iC, iX, 3, 0) // parent X is never tracked
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oX, iC, iX, 3, 0, 4)) {
		t.Fatal("finalized over an untracked ancestor")
	}
	e.mu.RLock()
	claimed := e.pendingBlocks[oC].finalizing
	e.mu.RUnlock()
	if claimed {
		t.Fatal("a failed finalize kept its claim")
	}
	e.consensus.mu.Lock()
	e.consensus.blocks[oC].rejected = true
	e.consensus.mu.Unlock()
	e.commitRejects([]blockAction{{blockID: oC, vmBlock: c}})
	if c.RejectCalled() != 1 {
		t.Fatalf("Reject=%d, want 1", c.RejectCalled())
	}
}

// A's own cert arrives first and clears A's reject without re-tracking it; the cert for A's child
// must not fold A, since no VM object exists to Accept.
func TestOverrideThenChildCertDefers(t *testing.T) {
	rt, vs, chainID, a, c, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC, oG, iG := id[0], id[1], id[2], id[3], id[4], id[5]
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oA, oG, iA, iG, 2, 0, 4))
	if e.consensus.RejectCommitted(oA) {
		t.Fatal("precondition: A's own cert must clear its reject")
	}
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)) {
		t.Fatal("finalized a child over an ancestor with no VM object")
	}
	if _, ok := e.consensus.FinalizedBlockAtHeight(2); ok || a.AcceptCalled() != 0 || c.AcceptCalled() != 0 {
		t.Fatalf("A was folded without VM.Accept (A=%d C=%d)", a.AcceptCalled(), c.AcceptCalled())
	}
}

// A deferred finalize asks for the rejected ancestor even though consensus still tracks it, and
// the ancestor, delivered fresh, lets the retried child cert finalize the chain.
func TestDeferFetchesRejectedAncestorAndRecovers(t *testing.T) {
	rt, vs, chainID, a, c, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC, oG, iG := id[0], id[1], id[2], id[3], id[4], id[5]
	rc := &recordingCatchup{}
	e.mu.Lock()
	e.catchup = rc
	e.mu.Unlock()
	rt.config.Catchup = rc
	certC := canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)
	if rt.HandleIncomingCert(certC) {
		t.Fatal("finalized over a rejected ancestor")
	}
	if rc.count() != 1 || rc.missing[0] != oA {
		t.Fatalf("fetches=%d missing=%v, want one for %s", rc.count(), rc.missing, oA)
	}
	if e.consensus.RejectCommitted(oA) || overrides(rt) != 1 {
		t.Fatalf("the descendant cert did not lift the reject (committed=%v overrides=%d)", e.consensus.RejectCommitted(oA), overrides(rt))
	}
	fresh := &verifyOnceBlock{id: oA, parentID: oG, height: 2, timestamp: time.Now(), bytes: oA[:]}
	old := a
	rt.config.VM = finalVM{verifyOnceVM: &verifyOnceVM{}, held: finalBlock{old}, parsed: innerBlock{fresh, iA, iG}}
	if err := rt.AcceptCatchupBlock(context.Background(), oA[:], canonicalCert(t, vs, chainID, oA, oG, iA, iG, 2, 0, 4)); err != nil {
		t.Fatalf("delivering the ancestor failed: %v", err)
	}
	if fresh.AcceptCalled() != 1 || old.AcceptCalled() != 0 || c.AcceptCalled() != 1 {
		t.Fatalf("fresh A=%d old A=%d C=%d, want 1/0/1", fresh.AcceptCalled(), old.AcceptCalled(), c.AcceptCalled())
	}
}

// G -> A(rejected) -> B -> C: the rejected ancestor is two levels up.
func TestDeepRejectedAncestorDefers(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
	iA, oA, iB, oB, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4))
	a := trackEnvelope(rt, oA, oG, iA, iG, 2, 0)
	b := trackEnvelope(rt, oB, oA, iB, iA, 3, 0)
	trackEnvelope(rt, oC, oB, iC, iB, 4, 0)
	e.consensus.mu.Lock()
	e.consensus.blocks[oA].rejected = true
	e.consensus.mu.Unlock()
	e.commitRejects([]blockAction{{blockID: oA, vmBlock: a}})
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oB, iC, iB, 4, 0, 4)) {
		t.Fatal("finalized over a rejected grandparent")
	}
	if _, ok := e.consensus.FinalizedBlockAtHeight(2); ok || a.AcceptCalled() != 0 || b.AcceptCalled() != 0 {
		t.Fatalf("the ledger folded a rejected grandparent (A=%d B=%d)", a.AcceptCalled(), b.AcceptCalled())
	}
}

// innerBlock is a VM block that exposes the inner execution commitment of a wrapped block.
type innerBlock struct {
	*verifyOnceBlock
	inner, parentInner ids.ID
}

func (b innerBlock) CanonicalID() ids.ID        { return b.inner }
func (b innerBlock) ParentCanonicalID() ids.ID  { return b.parentInner }
func (b innerBlock) ExecutionStateRoot() ids.ID { return ids.Empty }
func (b innerBlock) PayloadRoot() ids.ID        { return ids.Empty }

// failAccept is a VM block whose Accept fails.
type failAccept struct{ *verifyOnceBlock }

func (failAccept) Accept(context.Context) error { return errors.New("vm accept failed") }

// A finalize that fails while it holds an ancestor's claim releases every claim it took.
func TestFailedFinalizeReleasesAncestorClaims(t *testing.T) {
	rt, vs, chainID := certRig(t)
	e := rt.Transitive
	iG, oG := ids.GenerateTestID(), ids.GenerateTestID()
	iA, oA, iC, oC := ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	trackEnvelope(rt, oG, ids.Empty, iG, ids.Empty, 1, 0)
	rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oG, ids.Empty, iG, ids.Empty, 1, 0, 4))
	a := trackEnvelope(rt, oA, oG, iA, iG, 2, 0)
	trackEnvelope(rt, oC, oA, iC, iA, 3, 0)
	e.mu.Lock()
	e.pendingBlocks[oA].VMBlock = failAccept{a}
	e.mu.Unlock()
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)) {
		t.Fatal("finalized although VM.Accept failed")
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	for _, id := range []ids.ID{oA, oC} {
		if p, ok := e.pendingBlocks[id]; ok && p.finalizing {
			t.Fatalf("block %s kept its claim after a failed finalize", id)
		}
	}
}

// A certificate deferred on a rejected ancestor finalizes by itself once the ancestor arrives:
// no manual re-delivery.
func TestDeferredCertRedrivenWhenAncestorArrives(t *testing.T) {
	rt, vs, chainID, a, c, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC, oG, iG := id[0], id[1], id[2], id[3], id[4], id[5]
	rc := &recordingCatchup{}
	e.mu.Lock()
	e.catchup = rc
	e.mu.Unlock()
	rt.config.Catchup = rc
	if rt.HandleIncomingCert(canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 4)) {
		t.Fatal("finalized over a rejected ancestor")
	}
	fresh := &verifyOnceBlock{id: oA, parentID: oG, height: 2, timestamp: time.Now(), bytes: oA[:]}
	rt.config.VM = finalVM{verifyOnceVM: &verifyOnceVM{}, held: finalBlock{a}, parsed: innerBlock{fresh, iA, iG}}
	if err := rt.AcceptCatchupBlock(context.Background(), oA[:], canonicalCert(t, vs, chainID, oA, oG, iA, iG, 2, 0, 4)); err != nil {
		t.Fatalf("delivering the ancestor failed: %v", err)
	}
	if _, ok := e.consensus.FinalizedBlockAtHeight(3); !ok || c.AcceptCalled() != 1 || fresh.AcceptCalled() != 1 {
		t.Fatalf("the deferred cert did not finalize by itself (A=%d C=%d)", fresh.AcceptCalled(), c.AcceptCalled())
	}
}

// A held certificate is never trusted: re-driving runs the full verification, so a forged one
// finalizes nothing and is dropped.
func TestRedriveVerifiesDeferredCerts(t *testing.T) {
	rt, vs, chainID, _, c, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC := id[0], id[1], id[2], id[3]
	e.consensus.ClearReject(oA)
	e.mu.Lock()
	e.pendingBlocks[oA] = &PendingBlock{ConsensusBlock: &Block{id: oA}, VMBlock: &verifyOnceBlock{id: oA}, ProposedAt: time.Now()}
	e.mu.Unlock()
	e.deferCert(oA, canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, 0, 2)) // sub-quorum
	rt.redriveDeferred()
	if _, ok := e.consensus.FinalizedBlockAtHeight(3); ok || c.AcceptCalled() != 0 {
		t.Fatal("a forged deferred cert finalized")
	}
	e.deferredMu.Lock()
	left := len(e.deferred)
	e.deferredMu.Unlock()
	if left != 0 {
		t.Fatalf("%d deferred certs left after the re-drive", left)
	}
}

// The deferred set dedupes by cert hash, caps per ancestor and in total, and expires by TTL.
func TestDeferredSetBounds(t *testing.T) {
	e := NewWithConfig(Config{Params: params5()})
	anc := ids.GenerateTestID()
	e.deferCert(anc, []byte("one"))
	e.deferCert(anc, []byte("one"))
	if n := len(e.deferred[anc]); n != 1 {
		t.Fatalf("duplicate kept: %d entries", n)
	}
	for i := 0; i < 20; i++ {
		e.deferCert(anc, []byte{byte(i), 1})
	}
	if n := len(e.deferred[anc]); n != maxDeferredPerAncestor {
		t.Fatalf("per-ancestor cap: %d entries, want %d", n, maxDeferredPerAncestor)
	}
	for i := 0; i < maxDeferredCerts; i++ {
		e.deferCert(ids.GenerateTestID(), []byte{byte(i), 2})
	}
	total := 0
	for _, ds := range e.deferred {
		total += len(ds)
	}
	if total > maxDeferredCerts {
		t.Fatalf("total cap: %d entries, want at most %d", total, maxDeferredCerts)
	}
	e.deferredMu.Lock()
	for k, ds := range e.deferred {
		for i := range ds {
			ds[i].at = time.Now().Add(-2 * deferredCertTTL)
		}
		e.deferred[k] = ds
	}
	e.deferredMu.Unlock()
	e.deferCert(ids.GenerateTestID(), []byte("fresh"))
	if len(e.deferred) != 1 {
		t.Fatalf("expired entries kept: %d ancestors", len(e.deferred))
	}
}

// A re-drive pass attempts each stored certificate once and terminates, however the set looks.
func TestRedriveTerminatesWithOneAttemptPerCert(t *testing.T) {
	rt, vs, chainID, _, _, id := ancestorRig(t)
	e := rt.Transitive
	oA, iA, oC, iC := id[0], id[1], id[2], id[3]
	e.consensus.ClearReject(oA)
	e.mu.Lock()
	e.pendingBlocks[oA] = &PendingBlock{ConsensusBlock: &Block{id: oA}, VMBlock: &verifyOnceBlock{id: oA}, ProposedAt: time.Now()}
	e.mu.Unlock()
	for n := 0; n < 3; n++ {
		e.deferCert(oA, canonicalCert(t, vs, chainID, oC, oA, iC, iA, 3, uint32(n), 2))
	}
	done := make(chan struct{})
	go func() { rt.redriveDeferred(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the re-drive did not terminate")
	}
	if got := atomic.LoadUint64(&e.redriveAttempts); got != 3 {
		t.Fatalf("attempts=%d, want one per stored cert (3)", got)
	}
}
