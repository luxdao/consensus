// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// nonvalidator_gate_test.go — a node with no stake neither builds nor signs.
//
// Observed: a non-validator built a block, failed the next one, and kept broadcasting
// votes. Building and signing are validator acts; the engine refuses both (and the
// proposals and polls that follow a build) when the node is outside the validator set
// it samples from, and keeps working on an empty set so bootstrap and dev nets run.

package chain

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/consensus/config"
	"github.com/luxfi/consensus/engine/chain/block"
	"github.com/luxfi/ids"
	"github.com/luxfi/log"
)

// stakeSet is a validator set with weights, the shape validators.Manager has.
type stakeSet map[ids.NodeID]uint64

func (s stakeSet) Sample(ids.ID, int) ([]ids.NodeID, error) {
	out := make([]ids.NodeID, 0, len(s))
	for id := range s {
		out = append(out, id)
	}
	return out, nil
}
func (s stakeSet) Count(ids.ID) int                        { return len(s) }
func (s stakeSet) GetLight(_ ids.ID, id ids.NodeID) uint64 { return s[id] }

// buildVM counts BuildBlock calls and hands back a fresh child each time.
type buildVM struct {
	*catchupVM
	built atomic.Int64
}

func (v *buildVM) BuildBlock(context.Context) (block.Block, error) {
	n := v.built.Add(1)
	b := &verifyOnceBlock{
		id: ids.GenerateTestID(), parentID: ids.Empty, height: uint64(n),
		timestamp: time.Now(), bytes: []byte{byte(n)},
	}
	v.register(b)
	return b, nil
}

type outbox struct {
	puts, pushes, pulls, votes atomic.Int64
}

func (o *outbox) GossipPut(ids.ID, ids.ID, []byte) int { o.puts.Add(1); return 1 }
func (o *outbox) SendPushQuery(ids.ID, ids.ID, []byte, []ids.NodeID) int {
	o.pushes.Add(1)
	return 1
}
func (o *outbox) SendPullQuery(ids.ID, ids.ID, ids.ID, []ids.NodeID) int { o.pulls.Add(1); return 1 }
func (o *outbox) SendVote(ids.ID, ids.NodeID, ids.ID) error              { return nil }

func gateRuntime(t *testing.T, set stakeSet, self ids.NodeID) (*Runtime, *buildVM, *outbox) {
	t.Helper()
	vm := &buildVM{catchupVM: newCatchupVM()}
	out := &outbox{}
	p := config.Parameters{K: 1, AlphaPreference: 1, AlphaConfidence: 1, Beta: 1}
	rt := NewRuntime(NetworkConfig{
		ChainID: ids.GenerateTestID(), NetworkID: ids.GenerateTestID(), NodeID: self,
		Logger: log.Noop(), Params: &p, VM: vm, Gossiper: out, Validators: set,
	})
	if err := rt.Start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Stop(context.Background()) })
	return rt, vm, out
}

func demandBuild(rt *Runtime) {
	ch := make(chan block.Message, 1)
	go rt.ForwardVMNotifications(ch)
	ch <- block.Message{Type: block.PendingTxs}
	close(ch)
	time.Sleep(300 * time.Millisecond)
}

func TestNonValidatorNeverBuildsProposesOrSigns(t *testing.T) {
	self := ids.GenerateTestNodeID()
	other := ids.GenerateTestNodeID()

	// Outside a populated set: nothing built, nothing sent, nothing signed.
	rt, vm, out := gateRuntime(t, stakeSet{other: 100}, self)
	demandBuild(rt)
	if n := vm.built.Load(); n != 0 {
		t.Fatalf("a node with no stake built %d blocks", n)
	}
	if out.puts.Load()+out.pushes.Load()+out.pulls.Load() != 0 {
		t.Fatal("a node with no stake sent a proposal or poll")
	}
	if rt.Transitive.reserveSlotForSign(1, ids.GenerateTestID()) {
		t.Fatal("a node with no stake reserved a signing slot")
	}
	if rt.Transitive.hasSignedHeight(1) {
		t.Fatal("a vote slot was bound for a vote never cast")
	}

	// Inside the set: it builds, and may sign.
	rt, vm, _ = gateRuntime(t, stakeSet{other: 100, self: 100}, self)
	demandBuild(rt)
	if vm.built.Load() == 0 {
		t.Fatal("a validator stopped building")
	}
	if !rt.Transitive.reserveSlotForSign(50, ids.GenerateTestID()) {
		t.Fatal("a validator was refused a signing slot")
	}

	// Empty set: bootstrap / single-node dev. Everyone acts.
	rt, vm, _ = gateRuntime(t, stakeSet{}, self)
	demandBuild(rt)
	if vm.built.Load() == 0 {
		t.Fatal("an empty validator set locked the node out of building")
	}
}

// A proposer whose node has no stake sends no proposal and no poll, even for a block
// it already holds (a validator removed mid-flight, an undecided own proposal re-polled).
func TestNonValidatorProposerSendsNothing(t *testing.T) {
	for _, member := range []bool{false, true} {
		out := &outbox{}
		p := &gossiperProposer{gossiper: out, chainID: ids.GenerateTestID(), networkID: ids.GenerateTestID(),
			nodeID: ids.GenerateTestNodeID(), k: 1, member: func() bool { return member }}
		_ = p.Propose(context.Background(), BlockProposal{BlockID: ids.GenerateTestID(), BlockData: []byte("b")})
		_ = p.RequestVotes(context.Background(), VoteRequest{BlockID: ids.GenerateTestID(), BlockData: []byte("b")})
		sent := out.puts.Load() + out.pushes.Load() + out.pulls.Load()
		if member && sent == 0 {
			t.Fatal("a validator's proposer sent nothing")
		}
		if !member && sent != 0 {
			t.Fatalf("a non-validator's proposer sent %d messages", sent)
		}
	}
}

// gateRuntimeQuorum is gateRuntime with a recording quorum gossiper, so a vote that
// leaves the node is visible.
func gateRuntimeQuorum(t *testing.T, set stakeSet, self ids.NodeID, lg log.Logger) (*Runtime, *recordingGossiper, *outbox) {
	t.Helper()
	rec := &recordingGossiper{}
	out := &outbox{}
	p := config.Parameters{K: 1, AlphaPreference: 1, AlphaConfidence: 1, Beta: 1}
	rt := NewRuntime(NetworkConfig{
		ChainID: ids.GenerateTestID(), NetworkID: ids.GenerateTestID(), NodeID: self,
		Logger: lg, Params: &p, VM: &buildVM{catchupVM: newCatchupVM()},
		Gossiper: &certQuorumGossiper{rec: rec}, Validators: set,
	})
	_ = out
	if err := rt.Start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rt.Stop(context.Background()) })
	return rt, rec, out
}

// Restate re-broadcasts a standing vote. A node with no stake sends none even if it
// holds one (a validator removed after it voted); a validator does.
func TestNonValidatorRestatesNoVote(t *testing.T) {
	self, other := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	for _, member := range []bool{false, true} {
		set := stakeSet{other: 1}
		if member {
			set[self] = 1
		}
		rt, rec, _ := gateRuntimeQuorum(t, set, self, log.Noop())
		blockID := ids.GenerateTestID()
		rt.Transitive.mu.Lock()
		rt.Transitive.pendingBlocks[blockID] = &PendingBlock{
			certVotes: map[ids.NodeID]SignedVote{rt.Transitive.nodeID: {NodeID: rt.Transitive.nodeID, Accept: true, Signature: bytes.Repeat([]byte{7}, 64)}},
		}
		rt.Transitive.mu.Unlock()
		rt.Restate(blockID)
		rec.mu.Lock()
		sent := len(rec.votes)
		rec.mu.Unlock()
		if member && sent != 1 {
			t.Fatalf("a validator restated %d votes, want 1", sent)
		}
		if !member && sent != 0 {
			t.Fatalf("a node with no stake restated %d votes", sent)
		}
	}
}

// The runtime wires its membership into the proposer: a poll pushed through the
// engine's own send path leaves a validator and never a node with no stake.
func TestRuntimeProposerIsWiredToMembership(t *testing.T) {
	self, other := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	for _, member := range []bool{false, true} {
		set := stakeSet{other: 1}
		if member {
			set[self] = 1
		}
		rt, _, _ := gateRuntime(t, set, self)
		_ = rt
	}
	// gateRuntime's outbox is the proposer's gossiper; assert through it.
	for _, member := range []bool{false, true} {
		set := stakeSet{other: 1}
		if member {
			set[self] = 1
		}
		rt, _, out := gateRuntime(t, set, self)
		rt.Transitive.send(context.Background(), []push{{id: ids.GenerateTestID(), data: []byte("blk")}})
		pushed := out.pushes.Load() + out.pulls.Load()
		if member && pushed == 0 {
			t.Fatal("a validator's poll never left the engine")
		}
		if !member && pushed != 0 {
			t.Fatalf("a node with no stake polled %d times through the engine's send path", pushed)
		}
	}
}

// Build demand raised while outside the set is DROPPED, not kept: a node that joins
// the set later builds on the next trigger from its VM (which re-signals while
// transactions are pending), not on a backlog of stale demand, and the counter never
// grows while no build can happen.
func TestDemandWhileOutsideTheSetIsNotKept(t *testing.T) {
	self, other := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	set := stakeSet{other: 1}
	rt, vm, _ := gateRuntime(t, set, self)
	for i := 0; i < 3; i++ {
		demandBuild(rt)
	}
	if n := rt.Transitive.PendingBuildBlocks(); n != 0 {
		t.Fatalf("%d build demands are queued for a node that cannot build", n)
	}
	set[self] = 1 // the node joins
	time.Sleep(200 * time.Millisecond)
	if n := vm.built.Load(); n != 0 {
		t.Fatalf("joining the set built %d blocks from stale demand", n)
	}
	demandBuild(rt)
	if n := vm.built.Load(); n != 1 {
		t.Fatalf("a fresh trigger after joining built %d blocks, want 1", n)
	}
}

// A node with no stake declining to sign is not equivocation: no conflicting-sibling
// warning, no vote, no slot — and the flip into and out of the set is logged once each.
func TestNonValidatorSigningIsQuietAndFlipsAreLogged(t *testing.T) {
	self, other := ids.GenerateTestNodeID(), ids.GenerateTestNodeID()
	set := stakeSet{other: 1}
	var buf bytes.Buffer
	var mu syncBuf
	mu.b = &buf
	rt, _, _ := gateRuntimeQuorum(t, set, self, log.NewWriter(&mu))
	tr := rt.Transitive
	blockID := ids.GenerateTestID()
	pending := &PendingBlock{ConsensusBlock: &Block{id: blockID, parentID: ids.GenerateTestID(), height: 3}}
	tr.voteSigner = voteSignerFunc(func([]byte) ([]byte, error) { return []byte("sig"), nil })
	for i := 0; i < 3; i++ {
		tr.mu.Lock()
		tr.recordOwnVoteLocked(pending, blockID)
		tr.mu.Unlock()
	}
	if len(pending.certVotes) != 0 || tr.hasSignedHeight(3) {
		t.Fatal("a node with no stake signed")
	}
	if strings.Contains(mu.String(), "refusing to sign a conflicting sibling") {
		t.Fatalf("not signing was reported as a conflicting-sibling refusal:\n%s", mu.String())
	}
	set[self] = 1
	tr.mu.Lock()
	tr.recordOwnVoteLocked(pending, blockID)
	tr.mu.Unlock()
	set[self] = 0
	delete(set, self)
	tr.mu.Lock()
	tr.recordOwnVoteLocked(pending, blockID)
	tr.mu.Unlock()
	if n := strings.Count(mu.String(), "membership changed"); n != 2 {
		t.Fatalf("membership flips logged %d times, want 2 (in, then out):\n%s", n, mu.String())
	}
}

// syncBuf is a concurrency-safe log sink.
type syncBuf struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
