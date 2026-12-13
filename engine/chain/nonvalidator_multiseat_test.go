// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
)

// seatRoster is the validator set the engines sample and weigh from: five
// members. A node absent from it holds no stake.
type seatRoster map[ids.NodeID]uint64

func (r seatRoster) Sample(ids.ID, int) ([]ids.NodeID, error) {
	out := make([]ids.NodeID, 0, len(r))
	for id := range r {
		out = append(out, id)
	}
	return out, nil
}
func (r seatRoster) Count(ids.ID) int                        { return len(r) }
func (r seatRoster) GetLight(_ ids.ID, id ids.NodeID) uint64 { return r[id] }

// outCount counts what one node puts on the bus.
type outCount struct {
	*busGossiper
	blocks, votes atomic.Int64
}

func (g *outCount) GossipPut(c ids.ID, n ids.ID, b []byte) int {
	g.blocks.Add(1)
	return g.busGossiper.GossipPut(c, n, b)
}
func (g *outCount) SendPushQuery(c ids.ID, n ids.ID, b []byte, v []ids.NodeID) int {
	g.blocks.Add(1)
	return g.busGossiper.SendPushQuery(c, n, b, v)
}
func (g *outCount) BroadcastVote(c ids.ID, n ids.ID, id ids.ID, v []byte) int {
	g.votes.Add(1)
	return g.busGossiper.BroadcastVote(c, n, id, v)
}

// newSeatsWithObserver is five validator seats plus one node outside the set,
// on one bus. The sixth node's key is known to the verifier (it can sign), but
// it holds no stake in the roster the engines read.
func newSeatsWithObserver(t *testing.T) (net *simNet, out []*outCount) {
	t.Helper()
	params := prodParams5()
	vs := newTestValidatorSet(6)
	roster := seatRoster{}
	for i := 0; i < 5; i++ {
		roster[vs.nodeID(i)] = 100
	}
	bus := newSimBus()
	net = &simNet{t: t, vs: vs, bus: bus, chain: ids.GenerateTestID()}
	for i := 0; i < 6; i++ {
		vm := newSimVM()
		node := &simNode{nodeID: vs.nodeID(i), vm: vm, inbox: make(chan busMsg, 4096), stop: make(chan struct{}), up: true}
		g := &outCount{busGossiper: &busGossiper{bus: bus, self: vs.nodeID(i)}}
		out = append(out, g)
		rt := NewRuntime(NetworkConfig{
			ChainID: net.chain, NetworkID: ids.Empty, NodeID: vs.nodeID(i), Logger: log.Noop(),
			Gossiper: g, VM: vm, Params: &params, Validators: roster,
			VoteVerifier: vs, VoteSigner: vs.signerFor(i), StakeSource: vs,
			Catchup: &busCatchup{net: net, selfIdx: i},
		})
		if err := rt.Start(context.Background(), true); err != nil {
			t.Fatalf("node %d Start: %v", i, err)
		}
		node.rt = rt
		bus.register(node)
		net.nodes = append(net.nodes, node)
	}
	for _, n := range net.nodes {
		n.wg.Add(1)
		go n.run()
	}
	t.Cleanup(net.shutdown)
	return net, out
}

// Proves: a block built by a node outside the validator set, on a valid parent,
// changes no seat: no seat tracks it, none votes on it, none accepts it, no seat's
// finalized ledger moves, and the VM last accepted stays where it was. The
// non-validator sends no block and no vote.
//
// Engineering reason it fails on main: building and signing are not gated on
// validator-set membership, so the non-validator builds, gossips and votes, and
// the five seats finalize a block no validator proposed. Fixed by consensus #15.
func TestNonValidatorBlockOnValidParentChangesNoSeat(t *testing.T) {
	net, out := newSeatsWithObserver(t)
	observer := net.nodes[5]
	blk := newHonestBlock(ids.Empty, simGenesisRoot(), 1, "built-by-the-non-validator")
	net.build(5, blk)
	time.Sleep(1500 * time.Millisecond)

	for i, n := range net.nodes[:5] {
		if n.rt.HasPendingBlock(blk.ID()) {
			t.Errorf("seat %d tracks a non-validator's block", i)
		}
		if _, _, set := n.rt.FinalizedLedger(); set {
			t.Errorf("seat %d finalized something after a non-validator's block", i)
		}
		if got, _ := n.vm.LastAccepted(context.Background()); got != ids.Empty {
			t.Errorf("seat %d last accepted moved to %s", i, got)
		}
	}
	if n := out[5].blocks.Load(); n != 0 {
		t.Errorf("the non-validator sent %d block message(s)", n)
	}
	if n := out[5].votes.Load(); n != 0 {
		t.Errorf("the non-validator sent %d vote(s)", n)
	}
	observer.vm.mu.Lock()
	built := observer.vm.buildCount
	observer.vm.mu.Unlock()
	if built != 0 {
		t.Errorf("the non-validator's VM was asked to build %d time(s)", built)
	}
}

// Proves: with a non-validator present, the five seats still finalize a
// validator's block everywhere, and the non-validator follows it on the cert
// while sending no vote.
func TestSeatsFinalizeWhileANonValidatorFollowsWithoutVoting(t *testing.T) {
	net, out := newSeatsWithObserver(t)
	blk := newHonestBlock(ids.Empty, simGenesisRoot(), 1, "built-by-a-seat")
	net.build(0, blk)
	if !waitFor(emergeTO, func() bool {
		all, fork := net.finalizedEverywhere(blk)
		return all && !fork
	}) {
		t.Fatalf("not every node finalized the seat's block; heads=%v", net.headsAtHeight(1))
	}
	if n := out[5].votes.Load(); n != 0 {
		t.Errorf("the non-validator sent %d vote(s) while following", n)
	}
}
