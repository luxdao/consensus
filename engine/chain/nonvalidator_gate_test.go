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
	"context"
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

func (s stakeSet) Sample(ids.ID, int) ([]ids.NodeID, error) { return nil, nil }
func (s stakeSet) Count(ids.ID) int                         { return len(s) }
func (s stakeSet) GetLight(_ ids.ID, id ids.NodeID) uint64  { return s[id] }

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
	rt.Restate(ids.GenerateTestID()) // must not panic or send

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
