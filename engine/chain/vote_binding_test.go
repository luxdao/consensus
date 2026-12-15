// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/ids"
)

type bindingTestBlock struct {
	*testBlock
	canonical, parentCanonical, stateRoot ids.ID
}

func (b *bindingTestBlock) CanonicalID() ids.ID        { return b.canonical }
func (b *bindingTestBlock) ParentCanonicalID() ids.ID  { return b.parentCanonical }
func (b *bindingTestBlock) ExecutionStateRoot() ids.ID { return b.stateRoot }
func (b *bindingTestBlock) PayloadRoot() ids.ID        { return ids.Empty }

func TestVoteBindingPolicy_ParseAndEffective(t *testing.T) {
	if b, err := ParseVoteBinding(""); err != nil || b != VoteBindingTransport {
		t.Fatalf("empty string = (%v, %v), want (transport, nil)", b, err)
	}
	if b, err := ParseVoteBinding("TRANSPORT"); err != nil || b != VoteBindingTransport {
		t.Fatalf("TRANSPORT = (%v, %v), want (transport, nil)", b, err)
	}
	if b, err := ParseVoteBinding("executed"); err != nil || b != VoteBindingExecuted {
		t.Fatalf("executed = (%v, %v), want (executed, nil)", b, err)
	}
	if _, err := ParseVoteBinding("invalid"); !errors.Is(err, ErrUnknownVoteBinding) {
		t.Fatalf("invalid error = %v, want ErrUnknownVoteBinding", err)
	}

	root := fill(0xaa)
	var zero VoteBindingPolicy
	if got := zero.EffectiveStateRoot(100, root); got != ids.Empty {
		t.Fatalf("zero policy must default to Transport (Empty root), got %s", got)
	}
	exec := ExecutedPolicy()
	if got := exec.EffectiveStateRoot(0, root); got != root {
		t.Fatalf("ExecutedPolicy must preserve state root, got %s", got)
	}
	gated := UpgradeGatedPolicy(500)
	if got := gated.Effective(499); got != VoteBindingTransport {
		t.Fatalf("height 499 = %s, want transport", got)
	}
	if got := gated.EffectiveStateRoot(499, root); got != ids.Empty {
		t.Fatalf("height 499 root = %s, want empty", got)
	}
	if got := gated.Effective(500); got != VoteBindingExecuted {
		t.Fatalf("height 500 = %s, want executed", got)
	}
	if got := gated.EffectiveStateRoot(500, root); got != root {
		t.Fatalf("height 500 root = %s, want %s", got, root)
	}
}

func TestTransitive_VoteBindingControlsPositionStateRoot(t *testing.T) {
	stateRoot := fill(0x7e)
	blkAt := func(h uint64) *bindingTestBlock {
		return &bindingTestBlock{
			testBlock: &testBlock{
				id:       fill(byte(0x10 + h)),
				parentID: fill(byte(0x20 + h)),
				height:   h,
			},
			canonical:       fill(byte(0x30 + h)),
			parentCanonical: fill(byte(0x40 + h)),
			stateRoot:       stateRoot,
		}
	}

	// Default (zero policy) is Transport — preserves existing Go mainnet preimages.
	engDefault := New()
	posDefault := engDefault.TrackOwnProposalForTest(context.Background(), blkAt(10), 0)
	if posDefault.ExecutionStateRoot != ids.Empty {
		t.Fatalf("default engine ExecutionStateRoot = %s, want Empty (Transport)", posDefault.ExecutionStateRoot)
	}

	// Upgrade-gated at height 10: height 9 signs Transport, height 10 signs Executed.
	engGated := New(WithVoteBinding(UpgradeGatedPolicy(10)))
	posPre := engGated.TrackOwnProposalForTest(context.Background(), blkAt(9), 0)
	if posPre.ExecutionStateRoot != ids.Empty {
		t.Fatalf("pre-upgrade height 9 ExecutionStateRoot = %s, want Empty", posPre.ExecutionStateRoot)
	}
	posPost := engGated.TrackOwnProposalForTest(context.Background(), blkAt(10), 0)
	if posPost.ExecutionStateRoot != stateRoot {
		t.Fatalf("post-upgrade height 10 ExecutionStateRoot = %s, want %s", posPost.ExecutionStateRoot, stateRoot)
	}
	if bytes.Equal(CanonicalVoteMessage(posPre), CanonicalVoteMessage(posPost)) {
		t.Fatal("pre-upgrade Transport and post-upgrade Executed vote preimages must differ")
	}
}

type testBLSSet struct {
	nodes  []ids.NodeID
	sks    []bls.Signer
	pks    map[ids.NodeID]*bls.PublicKey
	stakes map[ids.NodeID]uint64
	total  uint64
}

func newTestBLSSet(t *testing.T, stakes []uint64) *testBLSSet {
	t.Helper()
	s := &testBLSSet{
		pks:    make(map[ids.NodeID]*bls.PublicKey, len(stakes)),
		stakes: make(map[ids.NodeID]uint64, len(stakes)),
	}
	for i, w := range stakes {
		sk, err := bls.NewSecretKey()
		if err != nil {
			t.Fatalf("bls.NewSecretKey: %v", err)
		}
		node := fillNode(byte(i + 1))
		s.nodes = append(s.nodes, node)
		s.sks = append(s.sks, sk)
		s.pks[node] = sk.PublicKey()
		s.stakes[node] = w
		s.total += w
	}
	return s
}

func (s *testBLSSet) VerifyVote(nodeID ids.NodeID, msg []byte, sig []byte, _ uint64) bool {
	pk, ok := s.pks[nodeID]
	if !ok {
		return false
	}
	parsed, err := bls.SignatureFromBytes(sig)
	if err != nil {
		return false
	}
	return bls.Verify(pk, parsed, msg)
}

func (s *testBLSSet) PublicKey(nodeID ids.NodeID, _ uint64) (*bls.PublicKey, bool) {
	pk, ok := s.pks[nodeID]
	return pk, ok
}

func (s *testBLSSet) Weight(nodeID ids.NodeID, _ uint64) uint64 { return s.stakes[nodeID] }
func (s *testBLSSet) SignerStake(uint64) uint64                 { return s.total }
func (s *testBLSSet) SignerCount(uint64) int                    { return len(s.nodes) }
func (s *testBLSSet) CarriedStake(uint64) uint64                { return s.total }

func TestQuorumCert_BLSAggregateAndBindingVerification(t *testing.T) {
	set := newTestBLSSet(t, []uint64{25, 25, 25, 25})
	chainID := fill(0x11)
	wrongChainID := fill(0x99)
	execRoot := fill(0x66)

	for _, tc := range []struct {
		name   string
		policy VoteBindingPolicy
	}{
		{"transport", TransportPolicy()},
		{"executed", ExecutedPolicy()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pos := tc.policy.NormalizePosition(VotePosition{
				ChainID:            chainID,
				Height:             42,
				Round:              0,
				BlockID:            fill(0x22),
				ParentID:           fill(0x33),
				CanonicalID:        fill(0x44),
				ParentCanonicalID:  fill(0x55),
				ExecutionStateRoot: execRoot,
				PayloadRoot:        ids.Empty,
				ValidatorSetRoot:   fill(0x88),
			})
			msg := CanonicalVoteMessage(pos)
			votes := make([]SignedVote, 0, 4)
			for i := 0; i < 4; i++ {
				sig, err := set.sks[i].Sign(msg)
				if err != nil {
					t.Fatalf("sign %d: %v", i, err)
				}
				votes = append(votes, SignedVote{
					NodeID:    set.nodes[i],
					Accept:    true,
					Signature: bls.SignatureToBytes(sig),
				})
			}

			cert, err := AssembleQuorumCert(pos, Quasar, uint32(SignerFloor(Quasar, 4)), votes)
			if err != nil {
				t.Fatalf("AssembleQuorumCert: %v", err)
			}
			aggSig, err := cert.AggregateBLSSignature()
			if err != nil {
				t.Fatalf("AggregateBLSSignature: %v", err)
			}

			if err := cert.VerifyBinding(chainID, tc.policy, execRoot); err != nil {
				t.Fatalf("VerifyBinding valid: %v", err)
			}
			if err := cert.VerifyWeightedForChain(chainID, set, set, 1); err != nil {
				t.Fatalf("VerifyWeightedForChain valid: %v", err)
			}
			if err := cert.VerifyBLSAggregateWeighted(chainID, set, set, 1, aggSig); err != nil {
				t.Fatalf("VerifyBLSAggregateWeighted valid: %v", err)
			}

			// 1. Reject tampered execution_state_root.
			tampered := *cert
			tampered.Position.ExecutionStateRoot[0] ^= 0xff
			if err := tampered.VerifyWeightedForChain(chainID, set, set, 1); !errors.Is(err, ErrQCSigInvalid) {
				t.Fatalf("tampered state root VerifyWeightedForChain = %v, want ErrQCSigInvalid", err)
			}
			if err := tampered.VerifyBLSAggregateWeighted(chainID, set, set, 1, aggSig); !errors.Is(err, ErrQCSigInvalid) {
				t.Fatalf("tampered state root VerifyBLSAggregateWeighted = %v, want ErrQCSigInvalid", err)
			}

			// 2. Reject wrong chainID (cross-chain replay).
			if err := cert.VerifyWeightedForChain(wrongChainID, set, set, 1); !errors.Is(err, ErrQCChainIDMismatch) {
				t.Fatalf("wrong chainID VerifyWeightedForChain = %v, want ErrQCChainIDMismatch", err)
			}
			if err := cert.VerifyBLSAggregateWeighted(wrongChainID, set, set, 1, aggSig); !errors.Is(err, ErrQCChainIDMismatch) {
				t.Fatalf("wrong chainID VerifyBLSAggregateWeighted = %v, want ErrQCChainIDMismatch", err)
			}

			// 3. Reject under-quorum (2 of 4 = 50% <= 2/3).
			under, err := AssembleQuorumCert(pos, Quasar, 2, votes[:2])
			if err != nil {
				t.Fatalf("AssembleQuorumCert under: %v", err)
			}
			underAgg, err := under.AggregateBLSSignature()
			if err != nil {
				t.Fatalf("AggregateBLSSignature under: %v", err)
			}
			if err := under.VerifyBLSAggregateWeighted(chainID, set, set, 1, underAgg); !errors.Is(err, ErrQCThresholdNotDerived) {
				t.Fatalf("under-quorum VerifyBLSAggregateWeighted = %v, want ErrQCThresholdNotDerived", err)
			}
			// Even if the under-quorum cert declares the real floor (3), 2 votes fails BelowThreshold.
			underDeclared3 := *under
			underDeclared3.Threshold = 3
			if err := underDeclared3.VerifyBLSAggregateWeighted(chainID, set, set, 1, underAgg); !errors.Is(err, ErrQCBelowThreshold) {
				t.Fatalf("under-quorum declared=3 = %v, want ErrQCBelowThreshold", err)
			}
		})
	}

	// 4. Reject exact 2/3 stake (strict > 2/3 required: 200 out of 300 with 3-of-4 signers).
	exactTwoThirdsSet := newTestBLSSet(t, []uint64{100, 50, 50, 100})
	pos := ExecutedPolicy().NormalizePosition(VotePosition{
		ChainID:            chainID,
		Height:             43,
		CanonicalID:        fill(0x45),
		ParentCanonicalID:  fill(0x44),
		ExecutionStateRoot: execRoot,
	})
	msg := CanonicalVoteMessage(pos)
	// First 3 validators hold 100 + 50 + 50 = 200 == floor(2*300/3), NOT strictly > 2/3!
	votes3 := make([]SignedVote, 0, 3)
	for i := 0; i < 3; i++ {
		sig, err := exactTwoThirdsSet.sks[i].Sign(msg)
		if err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
		votes3 = append(votes3, SignedVote{
			NodeID:    exactTwoThirdsSet.nodes[i],
			Accept:    true,
			Signature: bls.SignatureToBytes(sig),
		})
	}
	certExact, err := AssembleQuorumCert(pos, Quasar, uint32(SignerFloor(Quasar, 4)), votes3)
	if err != nil {
		t.Fatalf("AssembleQuorumCert exact 2/3: %v", err)
	}
	if err := certExact.VerifyBLSAggregateWeighted(chainID, exactTwoThirdsSet, exactTwoThirdsSet, 1, nil); !errors.Is(err, ErrQCStakeBelowSupermajority) {
		t.Fatalf("exact 2/3 stake VerifyBLSAggregateWeighted = %v, want ErrQCStakeBelowSupermajority", err)
	}
}
