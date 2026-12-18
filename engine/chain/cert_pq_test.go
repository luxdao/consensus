// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"sort"
	"testing"

	"lux.network/crypto/bls"
	"lux.network/crypto/mldsa"
	"lux.network/ids"
)

type testPQStakeAndKeys struct {
	weights map[ids.NodeID]uint64
	mldsaPK map[ids.NodeID]*mldsa.PublicKey
	blsPK   map[ids.NodeID]*bls.PublicKey
	total   uint64
}

func (s *testPQStakeAndKeys) Weight(nodeID ids.NodeID, _ uint64) uint64 {
	return s.weights[nodeID]
}
func (s *testPQStakeAndKeys) SignerStake(_ uint64) uint64  { return s.total }
func (s *testPQStakeAndKeys) SignerCount(_ uint64) int     { return len(s.weights) }
func (s *testPQStakeAndKeys) CarriedStake(_ uint64) uint64 { return s.total }
func (s *testPQStakeAndKeys) MLDSAPublicKey(nodeID ids.NodeID, _ uint64) (*mldsa.PublicKey, bool) {
	pk, ok := s.mldsaPK[nodeID]
	return pk, ok
}
func (s *testPQStakeAndKeys) VerifyVote(nodeID ids.NodeID, msg, sig []byte, _ uint64) bool {
	pk, ok := s.blsPK[nodeID]
	if !ok {
		return false
	}
	parsed, err := bls.SignatureFromBytes(sig)
	if err != nil {
		return false
	}
	return bls.Verify(pk, parsed, msg)
}

func makeIndependentPQCommittee(t *testing.T, chainID ids.ID, weights []uint64) (
	[]ids.NodeID,
	[]*mldsa.PrivateKey,
	[]*bls.SecretKey,
	*testPQStakeAndKeys,
	ids.ID,
) {
	t.Helper()
	n := len(weights)
	nodes := make([]ids.NodeID, n)
	for i := 0; i < n; i++ {
		// Distinct P2P NodeIDs (independent from ML-DSA-65 consensus keys!).
		nodes[i][0] = byte(i + 1)
		nodes[i][19] = 0xA0 + byte(i)
	}
	sort.Slice(nodes, func(i, j int) bool {
		return bytes.Compare(nodes[i][:], nodes[j][:]) < 0
	})

	pqKeys := make([]*mldsa.PrivateKey, n)
	blsKeys := make([]*bls.SecretKey, n)
	src := &testPQStakeAndKeys{
		weights: make(map[ids.NodeID]uint64, n),
		mldsaPK: make(map[ids.NodeID]*mldsa.PublicKey, n),
		blsPK:   make(map[ids.NodeID]*bls.PublicKey, n),
	}
	members := make([]PQValidatorMember, 0, n)

	for i, node := range nodes {
		sk, err := mldsa.GenerateKey(rand.Reader, mldsa.MLDSA65)
		if err != nil {
			t.Fatalf("mldsa.GenerateKey: %v", err)
		}
		pk := sk.Public().(*mldsa.PublicKey)
		// Chain-scoped ML-DSA-65 PoP binds independent consensus key to (chainID, node).
		pop, err := SignPQPoP(sk, chainID, node)
		if err != nil {
			t.Fatalf("SignPQPoP: %v", err)
		}
		if err := VerifyPQPoP(chainID, node, pk.Bytes(), pop); err != nil {
			t.Fatalf("VerifyPQPoP: %v", err)
		}
		// Cross-chain replay MUST be refused.
		otherChain := chainID
		otherChain[0] ^= 0xff
		if err := VerifyPQPoP(otherChain, node, pk.Bytes(), pop); !errors.Is(err, ErrQCPQPopInvalid) {
			t.Fatalf("expected ErrQCPQPopInvalid on wrong chain, got %v", err)
		}

		blsSK, err := bls.NewSecretKey()
		if err != nil {
			t.Fatalf("bls.NewSecretKey: %v", err)
		}

		pqKeys[i] = sk
		blsKeys[i] = blsSK
		src.weights[node] = weights[i]
		src.mldsaPK[node] = pk
		src.blsPK[node] = bls.PublicFromSecretKey(blsSK)
		src.total += weights[i]
		members = append(members, PQValidatorMember{
			NodeID:    node,
			Weight:    weights[i],
			PublicKey: pk.Bytes(),
		})
	}
	return nodes, pqKeys, blsKeys, src, HashPQValidatorSet(members)
}

func TestCanonicalPQVoteMessageRoundTripAndDomainSeparation(t *testing.T) {
	pos := VotePosition{
		ChainID:            ids.ID{0x11, 0x22},
		Height:             77,
		Round:              0,
		BlockID:            ids.ID{0xaa},
		ParentID:           ids.ID{0x99},
		CanonicalID:        ids.ID{0xbb},
		ParentCanonicalID:  ids.ID{0x88},
		ExecutionStateRoot: ids.ID{0xee},
		PayloadRoot:        ids.ID{0x77},
		ValidatorSetRoot:   ids.ID{0x66},
	}

	msg := CanonicalPQVoteMessage(pos)
	if len(msg) != PQVoteMessageLen {
		t.Fatalf("len(msg) = %d, want %d", len(msg), PQVoteMessageLen)
	}
	if string(msg[:len(PQVoteDomainTag)]) != PQVoteDomainTag {
		t.Fatalf("wrong domain tag: %q", msg[:len(PQVoteDomainTag)])
	}
	gotPos, accept, err := ReadPQVoteMessage(msg)
	if err != nil {
		t.Fatalf("ReadPQVoteMessage: %v", err)
	}
	if !accept {
		t.Fatal("expected accept=true")
	}
	if gotPos.ChainID != pos.ChainID || gotPos.Height != pos.Height ||
		gotPos.CanonicalID != pos.CanonicalID || gotPos.ExecutionStateRoot != pos.ExecutionStateRoot ||
		gotPos.ValidatorSetRoot != pos.ValidatorSetRoot {
		t.Fatalf("round-trip mismatch: got %+v want %+v", gotPos, pos)
	}

	// Reject leg is distinct from accept leg.
	rej := CanonicalPQRejectMessage(pos)
	if bytes.Equal(msg, rej) {
		t.Fatal("accept and reject messages must differ")
	}
	_, rejAccept, err := ReadPQVoteMessage(rej)
	if err != nil || rejAccept {
		t.Fatalf("ReadPQVoteMessage(reject) = (%v, %v), want (false, nil)", rejAccept, err)
	}

	// Legacy classical v2 BLS vote message MUST NOT decode as a PQ vote message.
	legacyMsg := CanonicalVoteMessage(pos)
	if _, _, err := ReadPQVoteMessage(legacyMsg); err == nil {
		t.Fatal("legacy v2 BLS message must fail ReadPQVoteMessage")
	}
}

func TestPQQuorumCertFiveValidatorsWeightedAndFailClosed(t *testing.T) {
	chainID := ids.ID{0x42, 0x01}
	nodes, pqKeys, blsKeys, src, setRoot := makeIndependentPQCommittee(t, chainID, []uint64{1, 1, 1, 1, 1})

	pos := VotePosition{
		ChainID:            chainID,
		Height:             100,
		Round:              0,
		BlockID:            ids.ID{0xaa},
		ParentID:           ids.ID{0x99},
		CanonicalID:        ids.ID{0xaa},
		ParentCanonicalID:  ids.ID{0x99},
		ExecutionStateRoot: ids.ID{0xee},
		PayloadRoot:        ids.ID{0x77},
		ValidatorSetRoot:   setRoot,
	}

	votes := make([]SignedVote, 5)
	for i := 0; i < 5; i++ {
		v, err := SignPQVote(pqKeys[i], nodes[i], pos)
		if err != nil {
			t.Fatalf("SignPQVote[%d]: %v", i, err)
		}
		votes[i] = v
	}

	// 1. 3 of 5 MUST FAIL (signer_floor(Quasar, 5) == 4).
	if _, err := AssemblePQQuorumCert(pos, Quasar, 4, votes[:3]); !errors.Is(err, ErrQCBelowThreshold) {
		t.Fatalf("3/5 must fail ErrQCBelowThreshold, got %v", err)
	}

	// 2. 4 of 5 PASSES + wire round-trip matches byte-for-byte.
	cert, err := AssemblePQQuorumCert(pos, Quasar, 4, votes[:4])
	if err != nil {
		t.Fatalf("AssemblePQQuorumCert(4/5): %v", err)
	}
	if cert.Version != QuorumCertVersionPQ {
		t.Fatalf("cert.Version = %d, want %d", cert.Version, QuorumCertVersionPQ)
	}
	if err := cert.VerifyPQWeighted(chainID, src, src, 1); err != nil {
		t.Fatalf("VerifyPQWeighted(4/5): %v", err)
	}
	wire, err := cert.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	decoded, err := UnmarshalQuorumCert(wire)
	if err != nil {
		t.Fatalf("UnmarshalQuorumCert: %v", err)
	}
	if !decoded.Equal(cert) {
		t.Fatal("decoded cert != original")
	}
	if err := decoded.VerifyPQWeighted(chainID, src, src, 1); err != nil {
		t.Fatalf("VerifyPQWeighted(decoded): %v", err)
	}

	// 3. Tampered ML-DSA-65 signature fails closed.
	tampered, _ := UnmarshalQuorumCert(wire)
	tampered.Votes[2].Signature[50] ^= 0xff
	if err := tampered.VerifyPQWeighted(chainID, src, src, 1); !errors.Is(err, ErrQCSigInvalid) {
		t.Fatalf("tampered sig must fail ErrQCSigInvalid, got %v", err)
	}

	// 4. Duplicate voter fails closed.
	dup, _ := UnmarshalQuorumCert(wire)
	dup.Votes = append(dup.Votes, dup.Votes[3])
	if err := dup.VerifyPQWeighted(chainID, src, src, 1); !errors.Is(err, ErrQCNotStrictlyIncreasing) {
		t.Fatalf("duplicate voter must fail ErrQCNotStrictlyIncreasing, got %v", err)
	}

	// 5. Out-of-order voters fail closed.
	unordered, _ := UnmarshalQuorumCert(wire)
	unordered.Votes[0], unordered.Votes[1] = unordered.Votes[1], unordered.Votes[0]
	if err := unordered.VerifyPQWeighted(chainID, src, src, 1); !errors.Is(err, ErrQCNotStrictlyIncreasing) {
		t.Fatalf("out-of-order voters must fail ErrQCNotStrictlyIncreasing, got %v", err)
	}

	// 6. Classical 96-byte BLS vote signature rejected fail-closed.
	classicalSig, _ := UnmarshalQuorumCert(wire)
	classicalSig.Votes[0].Signature = make([]byte, LegacyBLSSignatureLen)
	if err := classicalSig.VerifyPQWeighted(chainID, src, src, 1); !errors.Is(err, ErrQCPQClassicalRejected) {
		t.Fatalf("classical BLS sig must fail ErrQCPQClassicalRejected, got %v", err)
	}

	// 7. Classical v3 BLS cert rejected fail-closed by VerifyPQWeighted.
	blsMsg := CanonicalVoteMessage(pos)
	blsVotes := make([]SignedVote, 4)
	for i := 0; i < 4; i++ {
		blsVotes[i] = SignedVote{
			NodeID:    nodes[i],
			Accept:    true,
			Signature: bls.SignatureToBytes(bls.Sign(blsKeys[i], blsMsg)),
		}
	}
	legacyCert, err := AssembleQuorumCert(pos, Quasar, 4, blsVotes)
	if err != nil {
		t.Fatalf("AssembleQuorumCert(legacy): %v", err)
	}
	if err := legacyCert.VerifyPQWeighted(chainID, src, src, 1); !errors.Is(err, ErrQCPQClassicalRejected) {
		t.Fatalf("classical v3 BLS cert must fail ErrQCPQClassicalRejected, got %v", err)
	}

	// 8. Skewed weights: exact 2/3 stake (200/300 with 3-of-4 signers) MUST FAIL.
	nodes4, pqKeys4, _, src4, setRoot4 := makeIndependentPQCommittee(t, chainID, []uint64{100, 50, 50, 100})
	pos4 := pos
	pos4.ValidatorSetRoot = setRoot4
	v4 := make([]SignedVote, 3)
	for i := 0; i < 3; i++ {
		v4[i], _ = SignPQVote(pqKeys4[i], nodes4[i], pos4)
	}
	exactTwoThirds, err := AssemblePQQuorumCert(pos4, Quasar, 3, v4)
	if err != nil {
		t.Fatalf("AssemblePQQuorumCert(skewed): %v", err)
	}
	if err := exactTwoThirds.VerifyPQWeighted(chainID, src4, src4, 1); !errors.Is(err, ErrQCStakeBelowSupermajority) {
		t.Fatalf("exact 2/3 stake must fail ErrQCStakeBelowSupermajority, got %v", err)
	}
}

func TestPQActivationPolicyPreservesHistoricalBLSAndEnforcesPostUpgradePQ(t *testing.T) {
	chainID := ids.ID{0x55}
	nodes, pqKeys, blsKeys, src, setRoot := makeIndependentPQCommittee(t, chainID, []uint64{1, 1, 1, 1, 1})

	activation := uint64(1_083_571)
	policy := PQActivationPolicy{ActivationHeight: &activation}

	// Pre-upgrade block (height 1_083_570): historical BLS12-381 v3 verifies!
	prePos := VotePosition{
		ChainID:            chainID,
		Height:             1_083_570,
		CanonicalID:        ids.ID{0x10},
		ParentCanonicalID:  ids.ID{0x09},
		ExecutionStateRoot: ids.ID{0x20},
		ValidatorSetRoot:   setRoot,
	}
	blsMsg := CanonicalVoteMessage(prePos)
	blsVotes := make([]SignedVote, 4)
	for i := 0; i < 4; i++ {
		blsVotes[i] = SignedVote{
			NodeID:    nodes[i],
			Accept:    true,
			Signature: bls.SignatureToBytes(bls.Sign(blsKeys[i], blsMsg)),
		}
	}
	preCert, err := AssembleQuorumCert(prePos, Quasar, 4, blsVotes)
	if err != nil {
		t.Fatalf("AssembleQuorumCert(pre): %v", err)
	}
	if err := preCert.VerifyVersionedWeighted(policy, chainID, src, src, src, 1); err != nil {
		t.Fatalf("historical pre-upgrade BLS cert must verify: %v", err)
	}

	// Post-upgrade block (height 1_083_571): classical BLS v3 REJECTED, pure ML-DSA-65 v4 VERIFIES!
	postPos := prePos
	postPos.Height = 1_083_571
	postBlsMsg := CanonicalVoteMessage(postPos)
	postBlsVotes := make([]SignedVote, 4)
	for i := 0; i < 4; i++ {
		postBlsVotes[i] = SignedVote{
			NodeID:    nodes[i],
			Accept:    true,
			Signature: bls.SignatureToBytes(bls.Sign(blsKeys[i], postBlsMsg)),
		}
	}
	postLegacyCert, _ := AssembleQuorumCert(postPos, Quasar, 4, postBlsVotes)
	if err := postLegacyCert.VerifyVersionedWeighted(policy, chainID, src, src, src, 1); !errors.Is(err, ErrQCPQClassicalRejected) {
		t.Fatalf("classical BLS cert at/above activation height MUST be rejected, got %v", err)
	}

	postPQVotes := make([]SignedVote, 4)
	for i := 0; i < 4; i++ {
		postPQVotes[i], err = SignPQVote(pqKeys[i], nodes[i], postPos)
		if err != nil {
			t.Fatalf("SignPQVote: %v", err)
		}
	}
	postPQCert, err := AssemblePQQuorumCert(postPos, Quasar, 4, postPQVotes)
	if err != nil {
		t.Fatalf("AssemblePQQuorumCert(post): %v", err)
	}
	if err := postPQCert.VerifyVersionedWeighted(policy, chainID, src, src, src, 1); err != nil {
		t.Fatalf("post-upgrade PQ ML-DSA-65 cert must verify: %v", err)
	}

	// Held policy (ActivationHeight == nil) keeps historical BLS12-381 active.
	held := PQActivationPolicy{ActivationHeight: nil}
	if err := preCert.VerifyVersionedWeighted(held, chainID, src, src, src, 1); err != nil {
		t.Fatalf("held policy must preserve historical BLS12-381: %v", err)
	}
}

func TestPQSuitePolicyExcludesXWing(t *testing.T) {
	if err := SuiteMLDSA65.ValidateStrictPQ(); err != nil {
		t.Fatalf("SuiteMLDSA65 must pass strict PQ: %v", err)
	}
	if err := SuiteCorona.ValidateStrictPQ(); err != nil {
		t.Fatalf("SuiteCorona must pass strict PQ: %v", err)
	}
	if err := SuiteXWing.ValidateStrictPQ(); !errors.Is(err, ErrXWingExcluded) {
		t.Fatalf("SuiteXWing MUST be excluded with ErrXWingExcluded, got %v", err)
	}
	if err := SuiteHistoricalBLS12381.ValidateStrictPQ(); !errors.Is(err, ErrQCPQClassicalRejected) {
		t.Fatalf("SuiteHistoricalBLS12381 MUST be rejected under strict PQ, got %v", err)
	}
}

func TestCoronaThresholdCertWireAndWeightedVerification(t *testing.T) {
	chainID := ids.ID{0x77}
	nodes, _, _, src, setRoot := makeIndependentPQCommittee(t, chainID, []uint64{1, 1, 1, 1, 1})
	pos := VotePosition{
		ChainID:            chainID,
		Height:             200,
		CanonicalID:        ids.ID{0xcc},
		ParentCanonicalID:  ids.ID{0xbb},
		ExecutionStateRoot: ids.ID{0xdd},
		ValidatorSetRoot:   setRoot,
	}
	coronaSig := append([]byte(CoronaCertMagic), []byte{0x00, 0x01, 0xde, 0xad, 0xbe, 0xef}...)
	cert, err := AssembleCoronaThresholdCert(pos, Quasar, 4, nodes[:4], coronaSig)
	if err != nil {
		t.Fatalf("AssembleCoronaThresholdCert: %v", err)
	}
	wire, err := cert.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	decoded, err := UnmarshalCoronaThresholdCert(wire)
	if err != nil {
		t.Fatalf("UnmarshalCoronaThresholdCert: %v", err)
	}
	verifier := CoronaVerifierFunc(func(msg []byte, signers []ids.NodeID, sig []byte, _ uint64) bool {
		return len(msg) == CoronaThresholdMessageLen && len(signers) == 4 && bytes.Equal(sig, coronaSig)
	})
	if err := decoded.VerifyWeighted(chainID, verifier, src, 1); err != nil {
		t.Fatalf("VerifyWeighted(corona): %v", err)
	}

	// Trailing byte rejected.
	if _, err := UnmarshalCoronaThresholdCert(append(wire, 0x00)); !errors.Is(err, ErrCoronaWireCorrupt) {
		t.Fatalf("trailing byte must fail ErrCoronaWireCorrupt, got %v", err)
	}
	// Missing CORS magic rejected.
	if _, err := AssembleCoronaThresholdCert(pos, Quasar, 4, nodes[:4], []byte("BAD!")); !errors.Is(err, ErrCoronaSigInvalid) {
		t.Fatalf("missing CORS magic must fail ErrCoronaSigInvalid, got %v", err)
	}
}

func TestDurableVoteGuardProtectsPQDoubleSignAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vote-guard")

	g1, err := OpenVoteGuard(path)
	if err != nil {
		t.Fatalf("OpenVoteGuard: %v", err)
	}
	blockA := ids.ID{0xAA, 0x01}
	bindings := map[SlotKey]ids.ID{{Height: 500}: blockA}
	if err := g1.Persist(bindings, 499); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if err := g1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulated crash/restart: durable fsync'd bindings and finalized floor survive.
	g2, err := OpenVoteGuard(path)
	if err != nil {
		t.Fatalf("reopen OpenVoteGuard: %v", err)
	}
	defer g2.Close()
	snap := g2.Snapshot()
	if snap[SlotKey{Height: 500}] != blockA {
		t.Fatalf("recovered binding = %s, want %s", snap[SlotKey{Height: 500}], blockA)
	}
	if g2.FinalizedThrough() != 499 {
		t.Fatalf("recovered FinalizedThrough = %d, want 499", g2.FinalizedThrough())
	}
}

func TestCrossClientDeterministicPQVector(t *testing.T) {
	pos := VotePosition{
		ChainID:            ids.ID{0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11},
		Height:             42,
		Round:              0,
		BlockID:            ids.ID{0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22},
		ParentID:           ids.ID{0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x33},
		CanonicalID:        ids.ID{0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44},
		ParentCanonicalID:  ids.ID{0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55},
		ExecutionStateRoot: ids.ID{0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66},
		PayloadRoot:        ids.ID{0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77, 0x77},
		ValidatorSetRoot:   ids.ID{0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88, 0x88},
	}

	pqMsgHash := sha256.Sum256(CanonicalPQVoteMessage(pos))
	coronaMsgHash := sha256.Sum256(CanonicalCoronaMessage(pos))

	signers := []ids.NodeID{{0x01}, {0x02}, {0x03}, {0x04}}
	coronaSig := append([]byte(CoronaCertMagic), []byte{0x00, 0x01, 0xca, 0xfe}...)
	cCert, err := AssembleCoronaThresholdCert(pos, Quasar, 3, signers, coronaSig)
	if err != nil {
		t.Fatalf("AssembleCoronaThresholdCert: %v", err)
	}
	cWire, err := cCert.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	cWireHash := sha256.Sum256(cWire)

	const (
		wantPQMsgSHA256      = "7f94f5b8ec4e6097f0573373a12983819e2fb5285debd15a4dad60c44525a819"
		wantCoronaMsgSHA256  = "118b83676d7ec072aabe0ca78c8c3ff753ac949e76c64548ad0630baf22b64e4"
		wantCoronaWireSHA256 = "bb77753ded15c0502ddf306f6ba63c9a955a0f2a316c010494db521b6b569dd4"
	)
	if got := hex.EncodeToString(pqMsgHash[:]); got != wantPQMsgSHA256 {
		t.Fatalf("PQ_VOTE_MSG_SHA256 = %s, want %s", got, wantPQMsgSHA256)
	}
	if got := hex.EncodeToString(coronaMsgHash[:]); got != wantCoronaMsgSHA256 {
		t.Fatalf("CORONA_MSG_SHA256 = %s, want %s", got, wantCoronaMsgSHA256)
	}
	if got := hex.EncodeToString(cWireHash[:]); got != wantCoronaWireSHA256 {
		t.Fatalf("CORONA_CERT_WIRE_SHA256 = %s, want %s", got, wantCoronaWireSHA256)
	}
}
