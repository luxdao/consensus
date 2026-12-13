// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/luxfi/ids"
	"github.com/luxfi/log"
)

// genesisCatchup records every ancestor fetch a seat asks for.
type genesisCatchup struct {
	mu   sync.Mutex
	reqs []ids.ID
}

func (c *genesisCatchup) RequestAncestors(_ ids.ID, _ ids.ID, blockID ids.ID, _ ids.NodeID) error {
	c.mu.Lock()
	c.reqs = append(c.reqs, blockID)
	c.mu.Unlock()
	return nil
}

func (c *genesisCatchup) asked(id ids.ID) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, r := range c.reqs {
		if r == id {
			n++
		}
	}
	return n
}

// genesisSimBlock is the chain's height-0 block: a real block with a non-empty
// ID that every seat's VM holds as its last accepted block, as on a node whose
// VM initialised from a genesis file.
func genesisSimBlock() *simBlock {
	return &simBlock{parentID: ids.Empty, height: 0, ts: 1_700_000_000, stateRoot: simGenesisRoot(), parentStateRoot: simGenesisRoot()}
}

func newGenesisSimVM(g *simBlock) *simVM {
	vm := newSimVM()
	vm.blockByID[g.ID()] = g
	vm.stateByID[g.ID()] = g.stateRoot
	vm.lastAcc = g.ID()
	return vm
}

// newFreshGenesisNet is a five-seat in-process network over a fresh genesis:
// every seat has the same genesis block as its applied head and no history.
func newFreshGenesisNet(t *testing.T, g *simBlock) (*simNet, []*genesisCatchup) {
	t.Helper()
	params := prodParams5()
	vs := newTestValidatorSet(5)
	bus := newSimBus()
	chainID := ids.GenerateTestID()
	net := &simNet{t: t, vs: vs, bus: bus, chain: chainID}
	rec := make([]*genesisCatchup, 5)
	for i := 0; i < 5; i++ {
		vm := newGenesisSimVM(g)
		node := &simNode{nodeID: vs.nodeID(i), vm: vm, inbox: make(chan busMsg, 4096), stop: make(chan struct{}), up: true}
		rec[i] = &genesisCatchup{}
		rt := NewRuntime(NetworkConfig{
			ChainID:      chainID,
			NetworkID:    ids.Empty,
			NodeID:       vs.nodeID(i),
			Logger:       log.Noop(),
			Gossiper:     &busGossiper{bus: bus, self: vs.nodeID(i)},
			VM:           vm,
			Params:       &params,
			VoteVerifier: vs,
			VoteSigner:   vs.signerFor(i),
			StakeSource:  vs,
			Catchup:      rec[i],
		})
		if err := rt.Start(context.Background(), true); err != nil {
			t.Fatalf("seat %d Start: %v", i, err)
		}
		if _, _, err := SyncStateFromVM(context.Background(), vm, rt.Transitive); err != nil {
			t.Fatalf("seat %d SyncStateFromVM: %v", i, err)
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
	return net, rec
}

const freshGenesisBound = 20 * time.Second

// Proves: a fresh five-seat strict network (signed, verified votes; stake-weighted
// quorum; every seat holding the same genesis block as its applied head) finalizes
// height 1 on every seat, on one block, within a bound.
func TestFreshStrictGenesisFinalizesHeightOneOnEverySeat(t *testing.T) {
	g := genesisSimBlock()
	net, _ := newFreshGenesisNet(t, g)
	blk := newHonestBlock(g.ID(), simGenesisRoot(), 1, "first")
	net.build(0, blk)
	if !waitFor(freshGenesisBound, func() bool {
		all, fork := net.finalizedEverywhere(blk)
		return all && !fork
	}) {
		t.Fatalf("height 1 did not finalize on every seat within %s; heads=%v", freshGenesisBound, net.headsAtHeight(1))
	}
}

// OPEN BUG (fails on main).
//
// Proves: after startup on a fresh genesis, no seat asks the node layer for
// context on the genesis block, however many times it is relayed.
//
// Engineering reason it fails today: the genesis block is the applied head and
// the engine's recovery anchor, but it is not a tracked block and never has a
// cert, so consensus does not seed it as the finalized root. A relayed child of
// genesis is "a block already here" and HandleIncomingBlock asks for its parent
// (requestCatchup(parentID)); the parent is genesis, which no peer can serve a
// cert for. The node layer receives a fetch for a block that is already
// executed, and repeats it for every relayed child while the height-0 frontier
// stays "held but unfinalized".
func TestOpenBug_FreshGenesisSeatsNeverRequestContextForGenesis(t *testing.T) {
	g := genesisSimBlock()
	net, rec := newFreshGenesisNet(t, g)
	blk := newHonestBlock(g.ID(), simGenesisRoot(), 1, "first")
	net.build(0, blk)
	if !waitFor(freshGenesisBound, func() bool { all, _ := net.finalizedEverywhere(blk); return all }) {
		t.Fatalf("height 1 did not finalize within %s", freshGenesisBound)
	}
	// A late relay of the same block, as gossip re-delivers it.
	for i := range net.nodes {
		net.nodes[i].enqueue(busMsg{kind: msgBlock, from: net.nodes[(i+1)%5].nodeID, payload: blk.Bytes()})
	}
	time.Sleep(300 * time.Millisecond)
	for i, r := range rec {
		if n := r.asked(g.ID()); n != 0 {
			t.Errorf("seat %d requested context for the genesis block %d time(s)", i, n)
		}
	}
}
