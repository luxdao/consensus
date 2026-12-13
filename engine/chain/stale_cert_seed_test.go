// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// stale_cert_seed_test.go — a cert strictly BELOW the applied head finalizes nothing new,
// so it must never seed the certified ledger.
//
// A node restarts with its VM applied to N (the recovery hint) and the certified ledger
// unset. If the first cert to fold is a historical one at h < N, seeding the ledger at h
// puts the certified frontier UNDER the applied head. settledHeight then reports h, every
// block above is "above next", is tracked and deferred, and its own cert is never offered:
// the node never advances. Declining the stale cert leaves the ledger unset, so the first
// cert at or above the applied head seeds it by walking up from that head.
package chain

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/luxfi/consensus/engine/chain/block"

	"github.com/luxfi/ids"
)

const staleHint = uint64(1000)

// staleFixture is a DAG holding the applied head (staleHint) and its child (staleHint+1),
// plus an unrelated historical block at 831.
func staleFixture() (dag mapDAG, head, child, old ids.ID) {
	head, child, old = ids.GenerateTestID(), ids.GenerateTestID(), ids.GenerateTestID()
	dag = mapDAG{}
	dag.add(head, ids.Empty, staleHint)
	dag.add(child, head, staleHint+1)
	dag.add(old, ids.GenerateTestID(), 831)
	return
}

func TestStaleCert_BelowHintDoesNotSeed(t *testing.T) {
	dag, head, child, old := staleFixture()
	led := FinalityLedger{}.withHint(head, staleHint)

	next, plan, err := Finalize(led, Cert{Block: old, Height: 831, Canonical: old}, dag)
	if err != nil {
		t.Fatalf("stale cert must be a clean no-op, got %v", err)
	}
	if _, set := next.Height(); set {
		t.Fatalf("a cert below the applied head seeded the ledger")
	}
	if len(plan.Accept) != 0 || len(plan.Reject) != 0 || !plan.Stale {
		t.Fatalf("stale cert must yield an empty Stale plan: %+v", plan)
	}
	if !next.hasHint || next.hintHeight != staleHint || next.hint != head {
		t.Fatalf("hint lost: %+v", next)
	}

	// The next cert, for the block above the applied head, seeds and is accepted.
	next, plan, err = Finalize(next, Cert{Block: child, Parent: head, Height: staleHint + 1, Canonical: child}, dag)
	if err != nil {
		t.Fatalf("cert above the hint after a stale cert: %v", err)
	}
	if h, set := next.Height(); !set || h != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", h, set, staleHint+1)
	}
	if len(plan.Accept) != 1 || plan.Accept[0] != child {
		t.Fatalf("plan accepts %v, want [child]", plan.Accept)
	}
}

func TestStaleCert_RepeatedStaleCertsStayUnset(t *testing.T) {
	dag, head, child, _ := staleFixture()
	led := FinalityLedger{}.withHint(head, staleHint)
	for _, h := range []uint64{831, 500, 999, 831} {
		id := ids.GenerateTestID()
		dag.add(id, ids.GenerateTestID(), h)
		var err error
		var plan Plan
		led, plan, err = Finalize(led, Cert{Block: id, Height: h, Canonical: id}, dag)
		if err != nil || len(plan.Accept) != 0 {
			t.Fatalf("stale cert at %d: plan=%+v err=%v", h, plan, err)
		}
		if _, set := led.Height(); set {
			t.Fatalf("stale cert at %d seeded the ledger", h)
		}
	}
	led, _, err := Finalize(led, Cert{Block: child, Parent: head, Height: staleHint + 1, Canonical: child}, dag)
	if err != nil {
		t.Fatalf("live cert after stale certs: %v", err)
	}
	if h, set := led.Height(); !set || h != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", h, set, staleHint+1)
	}
}

// A cert exactly at the hint is the applied head's own cert: it still seeds, even naming a
// canonical other than the one the hint guessed.
func TestStaleCert_AtHintStillSeeds(t *testing.T) {
	dag, head, _, _ := staleFixture()
	led := FinalityLedger{}.withHint(head, staleHint)
	other := ids.GenerateTestID()
	next, plan, err := Finalize(led, Cert{Block: other, Height: staleHint, Canonical: other}, dag)
	if err != nil {
		t.Fatalf("cert at the hint: %v", err)
	}
	if h, set := next.Height(); !set || h != staleHint {
		t.Fatalf("ledger at (%d,%v), want %d", h, set, staleHint)
	}
	if len(plan.Accept) != 1 || plan.Accept[0] != other || plan.Stale {
		t.Fatalf("plan accepts %v stale=%v", plan.Accept, plan.Stale)
	}
}

// A cert above the hint still seeds by walking the tracked ancestry up from the head.
func TestStaleCert_AboveHintWalksUp(t *testing.T) {
	dag, head, child, _ := staleFixture()
	top := ids.GenerateTestID()
	dag.add(top, child, staleHint+2)
	led := FinalityLedger{}.withHint(head, staleHint)
	next, plan, err := Finalize(led, Cert{Block: top, Parent: child, Height: staleHint + 2, Canonical: top}, dag)
	if err != nil {
		t.Fatalf("cert above the hint: %v", err)
	}
	if h, _ := next.Height(); h != staleHint+2 {
		t.Fatalf("ledger height %d, want %d", h, staleHint+2)
	}
	if len(plan.Accept) != 2 || plan.Accept[0] != child || plan.Accept[1] != top {
		t.Fatalf("plan accepts %v, want [child top]", plan.Accept)
	}
}

// No hint (a genuine genesis) still seeds at the cert's height, whatever it is.
func TestStaleCert_NoHintStillSeeds(t *testing.T) {
	id := ids.GenerateTestID()
	next, _, err := Finalize(FinalityLedger{}, Cert{Block: id, Height: 831, Canonical: id}, mapDAG{})
	if err != nil {
		t.Fatalf("seed without a hint: %v", err)
	}
	if h, set := next.Height(); !set || h != 831 {
		t.Fatalf("ledger at (%d,%v), want 831", h, set)
	}
}

// TestStaleCert_RuntimeCatchupAdvances drives the production shape end to end: applied
// head at N with a hint and no certified ledger; a valid cert for a historical block
// arrives first, then block N+1 with its own valid cert. N+1 must be accepted by the VM
// and the ledger must land on N+1.
func TestStaleCert_RuntimeCatchupAdvances(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	head := newTestBlock(staleHint, ids.Empty, "applied@N")
	base.register(head)
	if err := vm.SetPreference(ctx, head.id); err != nil {
		t.Fatalf("seed applied head: %v", err)
	}
	if err := rt.Transitive.consensus.SyncState(head.id, staleHint); err != nil {
		t.Fatalf("import hint: %v", err)
	}
	old := newTestBlock(831, ids.GenerateTestID(), "old@831")
	old2 := newTestBlock(700, ids.GenerateTestID(), "old@700")
	base.register(old)
	base.register(old2)
	next := newTestBlock(staleHint+1, head.id, "next@N+1")
	base.register(next)

	for _, o := range []*verifyOnceBlock{old, old2} {
		cert := catchupCertFor(t, vs, chainID, o, []int{0, 1, 2, 3}, 4)
		if err := rt.AcceptCatchupBlock(ctx, o.bytes, cert); err != nil {
			t.Fatalf("stale cert at %d: %v", o.height, err)
		}
		if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
			t.Fatalf("stale cert at %d seeded the ledger at %d", o.height, fh)
		}
	}
	if _, applied, _ := rt.localLastAccepted(ctx); applied != staleHint {
		t.Fatalf("a stale cert moved the applied head to %d", applied)
	}

	cert := catchupCertFor(t, vs, chainID, next, []int{0, 1, 2, 3}, 4)
	if err := rt.AcceptCatchupBlock(ctx, next.bytes, cert); err != nil {
		t.Fatalf("block N+1 after stale certs: %v", err)
	}
	if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", fh, set, staleHint+1)
	}
	if got := next.AcceptCalled(); got != 1 {
		t.Fatalf("N+1 Accept called %d times, want 1", got)
	}
	if _, applied, _ := rt.localLastAccepted(ctx); applied != staleHint+1 {
		t.Fatalf("applied head %d, want %d", applied, staleHint+1)
	}
	// And the chain keeps going: the next block is the contiguous next height.
	n2 := newTestBlock(staleHint+2, next.id, "next@N+2")
	base.register(n2)
	if err := rt.AcceptCatchupBlock(ctx, n2.bytes, catchupCertFor(t, vs, chainID, n2, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("block N+2: %v", err)
	}
	if fh, _ := rt.Transitive.consensus.GetFinalizedHeight(); fh != staleHint+2 {
		t.Fatalf("ledger at %d, want %d", fh, staleHint+2)
	}
}

// The live lane: a stale cert delivered straight to HandleIncomingCert for a tracked
// block, then the live cert for N+1.
func TestStaleCert_LiveLane(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	head := newTestBlock(staleHint, ids.Empty, "applied@N")
	base.register(head)
	_ = vm.SetPreference(ctx, head.id)
	if err := rt.Transitive.consensus.SyncState(head.id, staleHint); err != nil {
		t.Fatalf("import hint: %v", err)
	}
	old := newTestBlock(831, ids.GenerateTestID(), "old@831")
	next := newTestBlock(staleHint+1, head.id, "next@N+1")
	base.register(old)
	base.register(next)
	rt.trackVerifiedForCatchup(ctx, old)
	rt.trackVerifiedForCatchup(ctx, next)

	if !rt.HandleIncomingCert(catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4)) {
		t.Fatalf("stale live cert was refused")
	}
	if _, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
		t.Fatalf("stale live cert seeded the ledger")
	}
	if !rt.HandleIncomingCert(catchupCertFor(t, vs, chainID, next, []int{0, 1, 2, 3}, 4)) {
		t.Fatalf("live cert for N+1 refused after a stale cert")
	}
	if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", fh, set, staleHint+1)
	}
}

// linkedChain registers blocks lo..hi, each the child of the last, and returns them by height.
func linkedChain(vm *catchupVM, lo, hi uint64) map[uint64]*verifyOnceBlock {
	out := map[uint64]*verifyOnceBlock{}
	parent := ids.Empty
	for h := lo; h <= hi; h++ {
		b := newTestBlock(h, parent, fmt.Sprintf("chain@%d", h))
		vm.register(b)
		out[h] = b
		parent = b.id
	}
	return out
}

// Real linkage: the stale block is an ANCESTOR of the applied head. The decline must not
// depend on the stale block being unrelated to the head.
func TestStaleCert_AncestorOfTheHead(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	c := linkedChain(base, 995, 1001)
	head := c[staleHint]
	_ = vm.SetPreference(ctx, head.id)
	if err := rt.Transitive.consensus.SyncState(head.id, staleHint); err != nil {
		t.Fatalf("hint: %v", err)
	}
	for _, h := range []uint64{996, 998, 999} {
		o := c[h]
		if err := rt.AcceptCatchupBlock(ctx, o.bytes, catchupCertFor(t, vs, chainID, o, []int{0, 1, 2, 3}, 4)); err != nil {
			t.Fatalf("stale ancestor %d: %v", h, err)
		}
		if _, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
			t.Fatalf("stale ancestor %d seeded the ledger", h)
		}
	}
	n := c[staleHint+1]
	if err := rt.AcceptCatchupBlock(ctx, n.bytes, catchupCertFor(t, vs, chainID, n, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("N+1: %v", err)
	}
	if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", fh, set, staleHint+1)
	}
	if n.AcceptCalled() != 1 {
		t.Fatalf("N+1 accepted %d times", n.AcceptCalled())
	}
}

// A declined cert is still FILED and served, and the tracked block is settled.
func TestStaleCert_StillServedAndSettled(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	c := linkedChain(base, 995, 1000)
	_ = vm.SetPreference(ctx, c[staleHint].id)
	if err := rt.Transitive.consensus.SyncState(c[staleHint].id, staleHint); err != nil {
		t.Fatalf("hint: %v", err)
	}
	old := c[997]
	cert := catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4)
	if err := rt.AcceptCatchupBlock(ctx, old.bytes, cert); err != nil {
		t.Fatalf("stale: %v", err)
	}
	got, ok := rt.Transitive.CertForBlock(old)
	if !ok || len(got) == 0 {
		t.Fatalf("a declined stale cert is not served")
	}
	rt.Transitive.mu.RLock()
	_, pending := rt.Transitive.pendingBlocks[old.id]
	rt.Transitive.mu.RUnlock()
	if pending {
		t.Fatalf("the stale block leaked in pendingBlocks")
	}
	if old.AcceptCalled() != 0 {
		t.Fatalf("stale block was re-accepted %d times", old.AcceptCalled())
	}
}

// failingHeadVM makes the applied head unreadable, as proposervm's dangling-anchor state does.
type failingHeadVM struct {
	*advancingVM
	failGet, failLast atomic.Bool
}

func (f *failingHeadVM) LastAccepted(ctx context.Context) (ids.ID, error) {
	if f.failLast.Load() {
		return ids.Empty, errors.New("dangling anchor")
	}
	return f.advancingVM.LastAccepted(ctx)
}

func (f *failingHeadVM) GetBlock(ctx context.Context, id ids.ID) (block.Block, error) {
	if f.failGet.Load() {
		if h, err := f.advancingVM.LastAccepted(ctx); err == nil && h == id {
			return nil, errors.New("dangling anchor")
		}
	}
	return f.advancingVM.GetBlock(ctx, id)
}

// An unreadable applied head must defer the fold, never seed blind at the cert's height.
func TestStaleCert_UnreadableHeadFailsClosed(t *testing.T) {
	for _, mode := range []string{"getblock", "lastaccepted"} {
		t.Run(mode, func(t *testing.T) {
			vs := newTestValidatorSet(5)
			base := newCatchupVM()
			vm := &failingHeadVM{advancingVM: &advancingVM{catchupVM: base}}
			rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
			ctx := context.Background()

			c := linkedChain(base, 995, 1001)
			_ = vm.SetPreference(ctx, c[staleHint].id)
			// No SyncState: the first fold must read the head itself.
			old, n := c[997], c[staleHint+1]
			if mode == "getblock" {
				vm.failGet.Store(true)
			} else {
				vm.failLast.Store(true)
			}
			err := rt.AcceptCatchupBlock(ctx, old.bytes, catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4))
			if !errors.Is(err, ErrCatchupDeferred) || !errors.Is(err, ErrAppliedHeadUnreadable) || errors.Is(err, ErrCatchupCertRejected) {
				t.Fatalf("an unreadable applied head must defer (not reject): %v", err)
			}
			if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
				t.Fatalf("seeded blind at %d with an unreadable head", fh)
			}
			if old.AcceptCalled() != 0 {
				t.Fatalf("stale block applied")
			}
			// Readable again: the same node recovers and advances.
			vm.failGet.Store(false)
			vm.failLast.Store(false)
			if err := rt.AcceptCatchupBlock(ctx, n.bytes, catchupCertFor(t, vs, chainID, n, []int{0, 1, 2, 3}, 4)); err != nil {
				t.Fatalf("N+1 once readable: %v", err)
			}
			if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != staleHint+1 {
				t.Fatalf("ledger at (%d,%v), want %d", fh, set, staleHint+1)
			}
		})
	}
}

// A VM that names NO block is a genuine genesis: the first cert seeds at its own height.
func TestStaleCert_GenesisVMStillSeeds(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	b := newTestBlock(1, ids.Empty, "genesis-child")
	base.register(b)
	if err := rt.AcceptCatchupBlock(context.Background(), b.bytes, catchupCertFor(t, vs, chainID, b, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("genesis seed: %v", err)
	}
	if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != 1 {
		t.Fatalf("ledger at (%d,%v), want 1", fh, set)
	}
}

// SyncStateFromVM must not record a hint at height 0 for a head it cannot read.
func TestSyncStateFromVM_UnreadableHeadIsAnError(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &failingHeadVM{advancingVM: &advancingVM{catchupVM: base}}
	rt, _, _ := newCatchupRuntime(t, vs, 0, vm)
	c := linkedChain(base, 999, 1000)
	_ = vm.SetPreference(context.Background(), c[staleHint].id)
	vm.failGet.Store(true)
	if _, _, err := SyncStateFromVM(context.Background(), vm, rt.Transitive); !errors.Is(err, ErrAppliedHeadUnreadable) {
		t.Fatalf("err = %v, want ErrAppliedHeadUnreadable", err)
	}
	if rt.Transitive.consensus.HasHint() {
		t.Fatalf("a hint was recorded for an unreadable head")
	}
}

// OnImportComplete with an unreadable head finishes bootstrap but records NO hint, so the
// first fold still fails closed and the stale-cert guard stays armed once the head reads.
func TestStaleCert_OnImportCompleteUnreadableHeadRecordsNoHint(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &failingHeadVM{advancingVM: &advancingVM{catchupVM: base}}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	c := linkedChain(base, 995, 1001)
	_ = vm.SetPreference(ctx, c[staleHint].id)
	vm.failGet.Store(true)
	if err := rt.OnImportComplete(ctx); err != nil {
		t.Fatalf("OnImportComplete: %v", err)
	}
	if !rt.IsBootstrapped() {
		t.Fatalf("bootstrap must still finish")
	}
	if rt.Transitive.consensus.HasHint() {
		t.Fatalf("a hint was recorded for an unreadable head")
	}

	old, n := c[997], c[staleHint+1]
	if err := rt.AcceptCatchupBlock(ctx, old.bytes, catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4)); !errors.Is(err, ErrCatchupDeferred) {
		t.Fatalf("fold with an unreadable head must defer: %v", err)
	}
	if _, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
		t.Fatalf("seeded with an unreadable head")
	}

	vm.failGet.Store(false)
	// Readable again: a stale cert is declined (guard armed) and N+1 advances.
	if err := rt.AcceptCatchupBlock(ctx, old.bytes, catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("stale cert once readable: %v", err)
	}
	if _, set := rt.Transitive.consensus.GetFinalizedHeight(); set {
		t.Fatalf("stale cert seeded the ledger — the guard was disarmed")
	}
	if err := rt.AcceptCatchupBlock(ctx, n.bytes, catchupCertFor(t, vs, chainID, n, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("N+1: %v", err)
	}
	if fh, set := rt.Transitive.consensus.GetFinalizedHeight(); !set || fh != staleHint+1 {
		t.Fatalf("ledger at (%d,%v), want %d", fh, set, staleHint+1)
	}
}

// A vote for a settled stale block takes the finalized-block path: it is not parked in
// bufferedVotes and triggers no fetch.
func TestStaleCert_VoteOnSettledBlockIsNotParked(t *testing.T) {
	vs := newTestValidatorSet(5)
	base := newCatchupVM()
	vm := &advancingVM{catchupVM: base}
	rt, chainID, _ := newCatchupRuntime(t, vs, 0, vm)
	ctx := context.Background()

	c := linkedChain(base, 995, 1000)
	_ = vm.SetPreference(ctx, c[staleHint].id)
	if err := rt.Transitive.consensus.SyncState(c[staleHint].id, staleHint); err != nil {
		t.Fatalf("hint: %v", err)
	}
	old := c[997]
	// A vote that outran the block is parked; settling the block must clear it.
	rt.Transitive.handleVote(Vote{BlockID: old.id, NodeID: vs.nodeID(2), Accept: true})
	rt.Transitive.mu.RLock()
	pre := len(rt.Transitive.bufferedVotes[old.id])
	rt.Transitive.mu.RUnlock()
	if pre == 0 {
		t.Fatalf("precondition: the early vote was not parked")
	}
	if err := rt.AcceptCatchupBlock(ctx, old.bytes, catchupCertFor(t, vs, chainID, old, []int{0, 1, 2, 3}, 4)); err != nil {
		t.Fatalf("stale: %v", err)
	}
	rt.Transitive.mu.RLock()
	_, settled := rt.Transitive.finalizedByCert[old.id]
	rt.Transitive.mu.RUnlock()
	if !settled {
		t.Fatalf("the settled stale block is not recorded in finalizedByCert")
	}
	rt.Transitive.handleVote(Vote{BlockID: old.id, NodeID: vs.nodeID(1), Accept: true})
	rt.Transitive.mu.RLock()
	parked := len(rt.Transitive.bufferedVotes[old.id])
	rt.Transitive.mu.RUnlock()
	if parked != 0 {
		t.Fatalf("vote on a settled block was parked (%d)", parked)
	}
}
