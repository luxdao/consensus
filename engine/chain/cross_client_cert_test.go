// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// cross_client_cert_test.go — deterministic cross-client BLS12-381 QuorumCert
// co-certification test shared byte-for-byte with Rust (lux-rs/node) and C++
// (lux-cpp/node).
//
// Committee (4 validators, equal weight 25, total 100, Quasar floor 3 / >66):
//
//	v0 (Go client)         seed=[0x11;32], node=[0x01;20], weight=25
//	v1 (Rust client)       seed=[0x22;32], node=[0x02;20], weight=25
//	v2 (C++ client)        seed=[0x33;32], node=[0x03;20], weight=25
//	v3 (Additional client) seed=[0x44;32], node=[0x04;20], weight=25
//
// Both Transport (execution_state_root=[0;32]) and Executed
// (execution_state_root=0xdeadbeef0405..1f) certificates are co-certified
// across all 4 validators, serialized to the canonical 764-byte wire format and
// 96-byte BLS12-381 aggregate signature, and independently verified (with
// negative rejection checks for tampered execution_state_root, under-quorum
// <= 2/3, and wrong chainID).
package chain

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/ids"
	blst "github.com/supranational/blst/bindings/go"
)

func crossClientExecutedRoot() ids.ID {
	var r ids.ID
	r[0], r[1], r[2], r[3] = 0xde, 0xad, 0xbe, 0xef
	for i := 4; i < ids.IDLen; i++ {
		r[i] = byte(i)
	}
	return r
}

func crossClientCommittee(t *testing.T) *testBLSSet {
	t.Helper()
	seeds := []byte{0x11, 0x22, 0x33, 0x44}
	s := &testBLSSet{
		pks:    make(map[ids.NodeID]*bls.PublicKey, 4),
		stakes: make(map[ids.NodeID]uint64, 4),
	}
	for i, sb := range seeds {
		seed := bytes.Repeat([]byte{sb}, 32)
		rawSK := blst.KeyGen(seed).Serialize()
		sk, err := bls.SecretKeyFromBytes(rawSK)
		if err != nil {
			t.Fatalf("SecretKeyFromBytes(%d): %v", i, err)
		}
		node := fillNode(byte(i + 1))
		s.nodes = append(s.nodes, node)
		s.sks = append(s.sks, sk)
		s.pks[node] = sk.PublicKey()
		s.stakes[node] = 25
		s.total += 25
	}
	return s
}

func TestCrossClient_BLS12381_CoCertification_TransportAndExecuted(t *testing.T) {
	set := crossClientCommittee(t)
	chainID := fill(0x11)
	wrongChainID := fill(0x99)
	execRoot := crossClientExecutedRoot()

	wantPKs := []string{
		"8e5a712e4cb2c51893c27ae19afb3455f3efcc66030dc25e13eb1afc2edf397317a0bb2d28a55513a32d7dcc404be3ba",
		"84640d72d66e4a7be7e62fc909109e8af3034540b68fe9fe6220cf90f0d1bd5d634dea9aef0eec55ca67604671b5cdc4",
		"b4ba9ccea9faac4f0b81846450099e3dc73fb24cb108fa22dd0ed525597d1adeaeda5bae25dd14918ceb70a8ddc9ae7d",
		"b8c60a603491e3da613602a90bb139450d1a3da406e462082adbf8a6cfc1bb49d73b43c74e46a80db6105d5610b2711c",
	}
	for i, n := range set.nodes {
		got := hex.EncodeToString(bls.PublicKeyToCompressedBytes(set.pks[n]))
		if got != wantPKs[i] {
			t.Fatalf("v%d pk = %s, want %s (cross-client parity)", i, got, wantPKs[i])
		}
	}

	wantAgg := map[string]string{
		"transport": "b1b5c9672187199a7ccccf768fd1f7996b17745ac7a82582e17b62633ec2a311d1dc8412b3f5c3f01ddd6c5026f7b2950bd1c802f98bd656d64c4767cde264fcff3a6258892a489f3808f4e3f9bab42621a654cbee59c2c099b706d4d6a4f29d",
		"executed":  "b643301f387ef9f4db2930c19a95d92877447e174b91077917ccecd7f122c2ef54e168c9519d339678481800f2ad2f1609ae12ffc1398c1e35ff290d338c2a0ce1a190dc13f9dc35f99a96e9f35d847689652d7a705e54bcc691caa4a4d53c13",
	}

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
			if len(msg) != 226 {
				t.Fatalf("CanonicalVoteMessage len = %d, want 226", len(msg))
			}

			votes := make([]SignedVote, 0, 4)
			for i := 0; i < 4; i++ {
				sig, err := set.sks[i].Sign(msg)
				if err != nil {
					t.Fatalf("sign v%d: %v", i, err)
				}
				sigBytes := bls.SignatureToBytes(sig)
				t.Logf("%s v%d sig=%s", tc.name, i, hex.EncodeToString(sigBytes))
				votes = append(votes, SignedVote{
					NodeID:    set.nodes[i],
					Accept:    true,
					Signature: sigBytes,
				})
			}

			cert, err := AssembleQuorumCert(pos, Quasar, uint32(SignerFloor(Quasar, 4)), votes)
			if err != nil {
				t.Fatalf("AssembleQuorumCert: %v", err)
			}
			wire, err := cert.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary: %v", err)
			}
			aggSig, err := cert.AggregateBLSSignature()
			if err != nil {
				t.Fatalf("AggregateBLSSignature: %v", err)
			}
			if gotAgg := hex.EncodeToString(aggSig); gotAgg != wantAgg[tc.name] {
				t.Fatalf("%s agg sig = %s, want %s (cross-client parity)", tc.name, gotAgg, wantAgg[tc.name])
			}
			if len(wire) != 764 {
				t.Fatalf("%s wire len = %d, want 764", tc.name, len(wire))
			}

			decoded, err := UnmarshalQuorumCert(wire)
			if err != nil {
				t.Fatalf("UnmarshalQuorumCert: %v", err)
			}
			if err := decoded.VerifyBinding(chainID, tc.policy, execRoot); err != nil {
				t.Fatalf("VerifyBinding: %v", err)
			}
			if err := decoded.VerifyWeightedForChain(chainID, set, set, 1); err != nil {
				t.Fatalf("VerifyWeightedForChain: %v", err)
			}
			if err := decoded.VerifyBLSAggregateWeighted(chainID, set, set, 1, aggSig); err != nil {
				t.Fatalf("VerifyBLSAggregateWeighted: %v", err)
			}

			// Negative 1: tampered execution_state_root (or mismatched binding mode).
			tampered := *decoded
			tampered.Position.ExecutionStateRoot[0] ^= 0x01
			if err := tampered.VerifyBLSAggregateWeighted(chainID, set, set, 1, aggSig); !errors.Is(err, ErrQCSigInvalid) {
				t.Fatalf("tampered execution_state_root = %v, want ErrQCSigInvalid", err)
			}
			otherPolicy := ExecutedPolicy()
			if tc.policy.Mode == VoteBindingExecuted {
				otherPolicy = TransportPolicy()
			}
			if err := decoded.VerifyBinding(chainID, otherPolicy, execRoot); !errors.Is(err, ErrQCStateRootMismatch) {
				t.Fatalf("cross-mode binding check = %v, want ErrQCStateRootMismatch", err)
			}

			// Negative 2: wrong chainID.
			if err := decoded.VerifyBLSAggregateWeighted(wrongChainID, set, set, 1, aggSig); !errors.Is(err, ErrQCChainIDMismatch) {
				t.Fatalf("wrong chainID = %v, want ErrQCChainIDMismatch", err)
			}

			// Negative 3: under-quorum (2 of 4 = 50% <= 2/3).
			under, err := AssembleQuorumCert(pos, Quasar, 2, votes[:2])
			if err != nil {
				t.Fatalf("AssembleQuorumCert under: %v", err)
			}
			if err := under.VerifyBLSAggregateWeighted(chainID, set, set, 1, nil); !errors.Is(err, ErrQCThresholdNotDerived) {
				t.Fatalf("under-quorum (threshold=2) = %v, want ErrQCThresholdNotDerived", err)
			}
			under.Threshold = 3
			if err := under.VerifyBLSAggregateWeighted(chainID, set, set, 1, nil); !errors.Is(err, ErrQCBelowThreshold) {
				t.Fatalf("under-quorum (threshold=3, 2 votes) = %v, want ErrQCBelowThreshold", err)
			}
		})
	}
}
