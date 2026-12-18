// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// cert_pq.go — Versioned Post-Quantum ML-DSA-65 validator votes, QuorumCerts
// (version 4), and Corona threshold finality certificate framing.
//
// Byte-identical to pkg/rust/src/pq.rs across every wire field, domain tag,
// FIPS 204 context string, proof-of-possession preimage, and verification
// clause:
//
//   - Historical version 3 (QuorumCertVersion = 3, "LUX/chain/vote/v2\x00")
//     is preserved read-only for pre-upgrade BLS12-381 finalized certificates.
//   - Post-Quantum version 4 (QuorumCertVersionPQ = 4, "LUX/chain/vote/v3-mldsa65\x00")
//     uses pure FIPS 204 ML-DSA-65 signatures from independent validator
//     consensus keys (distinct from P2P node identity keys).
//   - Corona threshold finality certificates (QCTypeCoronaThreshold = 2, magic
//     "CORS") provide compact post-quantum lattice threshold framing under the
//     same weighted quorum predicate.
//   - X-Wing is EXPLICITLY EXCLUDED from strict PQ suites because X-Wing
//     incorporates classical X25519.
package chain

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"lux.network/consensus/config"
	"lux.network/crypto/mldsa"
	"lux.network/ids"
	"lux.network/math"
)

const (
	// QuorumCertVersionPQ is the wire/struct version for pure Post-Quantum
	// ML-DSA-65 finality certificates. Distinct from historical BLS12-381
	// QuorumCertVersion = 3.
	QuorumCertVersionPQ uint16 = 4

	// QCTypeCoronaThreshold identifies a Corona lattice threshold finality cert.
	QCTypeCoronaThreshold QCType = 2

	// PQVoteDomainTag is the 26-byte NUL-terminated domain tag for ML-DSA-65 votes.
	PQVoteDomainTag = "LUX/chain/vote/v3-mldsa65\x00"

	// PQVoteContext is the FIPS 204 ML-DSA-65 context string for Quasar finality votes.
	PQVoteContext = "LUX_QUASAR_VOTE_V3_MLDSA65"

	// PQPopContext is the FIPS 204 ML-DSA-65 context string for chain-scoped
	// committee proof-of-possession binding an independent consensus key to a NodeID.
	PQPopContext = "LUX_QUASAR_COMMITTEE_POP_V3_MLDSA65"

	// CoronaThresholdDomainTag is the 20-byte NUL-terminated domain tag for
	// Corona threshold finality certificate messages.
	CoronaThresholdDomainTag = "LUX/chain/corona/v1\x00"

	// CoronaThresholdContext is the domain context for Corona threshold certs.
	CoronaThresholdContext = "LUX_QUASAR_CORONA_V1"

	// CoronaCertMagic is the 4-byte canonical wire magic for Corona threshold certs.
	CoronaCertMagic = "CORS"

	// PQPublicKeyLen is the FIPS 204 ML-DSA-65 public key byte length.
	PQPublicKeyLen = 1952

	// PQSignatureLen is the FIPS 204 ML-DSA-65 signature byte length.
	PQSignatureLen = 3309

	// LegacyBLSSignatureLen is the compressed BLS12-381 G2 signature byte length.
	LegacyBLSSignatureLen = 96

	// PQVoteMessageLen is the exact byte length of CanonicalPQVoteMessage.
	PQVoteMessageLen = len(PQVoteDomainTag) + 2 + 1 + 32 + 8 + 4 + 32*5 + 1 // 234

	// CoronaThresholdMessageLen is the exact byte length of CanonicalCoronaMessage.
	CoronaThresholdMessageLen = len(CoronaThresholdDomainTag) + 2 + 1 + 32 + 8 + 4 + 32*5 + 1 // 228
)

var (
	// ErrQCPQPubKeySourceNil is returned when VerifyPQWeighted is called with a nil PQ key source.
	ErrQCPQPubKeySourceNil = errors.New("chain: ML-DSA-65 public key source is nil; fail closed")
	// ErrQCPQClassicalRejected is returned when a classical BLS12-381 signature or
	// v3 certificate is presented where strict PQ finality is required.
	ErrQCPQClassicalRejected = errors.New("chain: classical BLS12-381 vote/cert rejected under PQ finality")
	// ErrQCPQSigLenInvalid is returned when a PQ vote signature is not 3,309 bytes.
	ErrQCPQSigLenInvalid = errors.New("chain: ML-DSA-65 signature length invalid")
	// ErrQCPQKeyInvalid is returned when an ML-DSA-65 public key fails decoding.
	ErrQCPQKeyInvalid = errors.New("chain: ML-DSA-65 public key invalid")
	// ErrQCPQPopInvalid is returned when a chain-scoped ML-DSA-65 PoP fails verification.
	ErrQCPQPopInvalid = errors.New("chain: ML-DSA-65 chain-scoped proof of possession invalid")
	// ErrXWingExcluded is returned whenever X-Wing is offered under strict PQ policy
	// because X-Wing incorporates classical X25519.
	ErrXWingExcluded = errors.New("chain: X-Wing is excluded from strict PQ policy (contains classical X25519)")
	// ErrCoronaVerifierNil is returned when VerifyWeighted is called on a Corona
	// threshold cert with a nil CoronaVerifier.
	ErrCoronaVerifierNil = errors.New("chain: corona verifier is nil; fail closed")
	// ErrCoronaWireCorrupt is returned when CoronaThresholdCert wire bytes are malformed.
	ErrCoronaWireCorrupt = errors.New("chain: corona threshold cert wire corrupt")
	// ErrCoronaSigInvalid is returned when a Corona threshold signature fails verification.
	ErrCoronaSigInvalid = errors.New("chain: corona threshold signature invalid")
)

// PQSuite identifies a consensus cryptographic suite.
type PQSuite uint8

const (
	// SuiteHistoricalBLS12381 is legacy pre-upgrade BLS12-381 (version 3 only).
	SuiteHistoricalBLS12381 PQSuite = 1
	// SuiteMLDSA65 is pure FIPS 204 ML-DSA-65 (version 4).
	SuiteMLDSA65 PQSuite = 2
	// SuiteCorona is pure post-quantum Corona lattice threshold signing.
	SuiteCorona PQSuite = 3
	// SuiteXWing marks hybrid X25519+ML-KEM-768 — EXPLICITLY EXCLUDED from strict PQ.
	SuiteXWing PQSuite = 0x91
)

// ValidateStrictPQ enforces that only pure post-quantum suites (ML-DSA-65 and
// Corona) are admitted under strict PQ policy. X-Wing is explicitly excluded
// because it incorporates classical X25519.
func (s PQSuite) ValidateStrictPQ() error {
	switch s {
	case SuiteMLDSA65, SuiteCorona:
		return nil
	case SuiteXWing:
		return ErrXWingExcluded
	case SuiteHistoricalBLS12381:
		return ErrQCPQClassicalRejected
	default:
		return fmt.Errorf("chain: unsupported PQ suite 0x%02x", uint8(s))
	}
}

// String returns the canonical suite identifier.
func (s PQSuite) String() string {
	switch s {
	case SuiteHistoricalBLS12381:
		return "bls12-381-historical"
	case SuiteMLDSA65:
		return "ml-dsa-65"
	case SuiteCorona:
		return "corona-pq"
	case SuiteXWing:
		return "x-wing-excluded"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(s))
	}
}

// CanonicalPQVoteMessage builds the exact 234-byte domain-separated message a
// validator signs with its independent ML-DSA-65 consensus key to vote ACCEPT.
func CanonicalPQVoteMessage(pos VotePosition) []byte {
	return canonicalPQVoteMessageFor(pos, true)
}

// CanonicalPQRejectMessage builds the exact 234-byte domain-separated message
// for a REJECT vote (accept=0x00).
func CanonicalPQRejectMessage(pos VotePosition) []byte {
	return canonicalPQVoteMessageFor(pos, false)
}

func canonicalPQVoteMessageFor(pos VotePosition, accept bool) []byte {
	buf := make([]byte, 0, PQVoteMessageLen)
	buf = append(buf, PQVoteDomainTag...)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], QuorumCertVersionPQ)
	buf = append(buf, u16[:]...)
	buf = append(buf, byte(QCFinality))
	buf = append(buf, pos.ChainID[:]...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], pos.Height)
	buf = append(buf, u64[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], pos.Round)
	buf = append(buf, u32[:]...)

	canonicalID := pos.CanonicalID
	if canonicalID == ids.Empty {
		canonicalID = pos.BlockID
	}
	parentCanonicalID := pos.ParentCanonicalID
	if parentCanonicalID == ids.Empty {
		parentCanonicalID = pos.ParentID
	}
	buf = append(buf, canonicalID[:]...)
	buf = append(buf, parentCanonicalID[:]...)
	buf = append(buf, pos.ExecutionStateRoot[:]...)
	buf = append(buf, pos.PayloadRoot[:]...)
	buf = append(buf, pos.ValidatorSetRoot[:]...)
	if accept {
		buf = append(buf, 0x01)
	} else {
		buf = append(buf, 0x00)
	}
	return buf
}

// ReadPQVoteMessage decodes a canonical 234-byte PQ ML-DSA-65 vote message,
// refusing legacy v2 BLS vote messages, wrong versions, and non-binary accept bytes.
func ReadPQVoteMessage(msg []byte) (VotePosition, bool, error) {
	if len(msg) != PQVoteMessageLen {
		return VotePosition{}, false, fmt.Errorf("%w: pq vote message len %d != %d",
			ErrQCWireCorrupt, len(msg), PQVoteMessageLen)
	}
	tagLen := len(PQVoteDomainTag)
	if string(msg[:tagLen]) != PQVoteDomainTag {
		return VotePosition{}, false, fmt.Errorf("%w: wrong pq vote domain tag", ErrQCWireCorrupt)
	}
	ver := binary.BigEndian.Uint16(msg[tagLen : tagLen+2])
	if ver != QuorumCertVersionPQ {
		return VotePosition{}, false, fmt.Errorf("%w: got %d want %d", ErrQCVersion, ver, QuorumCertVersionPQ)
	}
	role := QCType(msg[tagLen+2])
	if role != QCFinality {
		return VotePosition{}, false, fmt.Errorf("%w: got %d want %d", ErrQCType, role, QCFinality)
	}
	var pos VotePosition
	copy(pos.ChainID[:], msg[29:61])
	pos.Height = binary.BigEndian.Uint64(msg[61:69])
	pos.Round = binary.BigEndian.Uint32(msg[69:73])
	copy(pos.CanonicalID[:], msg[73:105])
	copy(pos.ParentCanonicalID[:], msg[105:137])
	copy(pos.ExecutionStateRoot[:], msg[137:169])
	copy(pos.PayloadRoot[:], msg[169:201])
	copy(pos.ValidatorSetRoot[:], msg[201:233])
	var accept bool
	switch msg[233] {
	case 0x00:
		accept = false
	case 0x01:
		accept = true
	default:
		return VotePosition{}, false, fmt.Errorf("%w: accept byte %d not 0 or 1", ErrQCWireCorrupt, msg[233])
	}
	return pos, accept, nil
}

// PQPoPClaim returns the canonical chain-scoped claim preimage binding an
// independent ML-DSA-65 consensus public key to a validator NodeID on a chain:
// `chain_id(32) || node_id(20) || pq_consensus_pk(1952)`.
func PQPoPClaim(chainID ids.ID, nodeID ids.NodeID, pubKey []byte) []byte {
	out := make([]byte, 0, ids.IDLen+ids.NodeIDLen+len(pubKey))
	out = append(out, chainID[:]...)
	out = append(out, nodeID[:]...)
	out = append(out, pubKey...)
	return out
}

// SignPQPoP produces a deterministic FIPS 204 ML-DSA-65 proof of possession
// over PQPoPClaim(chainID, nodeID, pk) under PQPopContext.
func SignPQPoP(sk *mldsa.PrivateKey, chainID ids.ID, nodeID ids.NodeID) ([]byte, error) {
	if sk == nil {
		return nil, ErrQCPQKeyInvalid
	}
	pk, ok := sk.Public().(*mldsa.PublicKey)
	if !ok || pk == nil {
		return nil, ErrQCPQKeyInvalid
	}
	claim := PQPoPClaim(chainID, nodeID, pk.Bytes())
	return sk.SignCtxDeterministic(claim, []byte(PQPopContext))
}

// VerifyPQPoP verifies a chain-scoped ML-DSA-65 proof of possession over
// PQPoPClaim(chainID, nodeID, pubKeyBytes) under PQPopContext.
func VerifyPQPoP(chainID ids.ID, nodeID ids.NodeID, pubKeyBytes, proof []byte) error {
	if len(pubKeyBytes) != PQPublicKeyLen {
		return fmt.Errorf("%w: got %d bytes want %d", ErrQCPQKeyInvalid, len(pubKeyBytes), PQPublicKeyLen)
	}
	if len(proof) != PQSignatureLen {
		return fmt.Errorf("%w: proof len %d != %d", ErrQCPQPopInvalid, len(proof), PQSignatureLen)
	}
	pk, err := mldsa.PublicKeyFromBytes(pubKeyBytes, mldsa.MLDSA65)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrQCPQKeyInvalid, err)
	}
	claim := PQPoPClaim(chainID, nodeID, pubKeyBytes)
	if !pk.VerifySignatureCtx(claim, proof, []byte(PQPopContext)) {
		return ErrQCPQPopInvalid
	}
	return nil
}

// SignPQVote signs CanonicalPQVoteMessage(pos) deterministically under
// PQVoteContext using the validator's independent ML-DSA-65 consensus key.
func SignPQVote(sk *mldsa.PrivateKey, nodeID ids.NodeID, pos VotePosition) (SignedVote, error) {
	if sk == nil {
		return SignedVote{}, ErrQCPQKeyInvalid
	}
	msg := CanonicalPQVoteMessage(pos)
	sig, err := sk.SignCtxDeterministic(msg, []byte(PQVoteContext))
	if err != nil {
		return SignedVote{}, err
	}
	return SignedVote{
		NodeID:    nodeID,
		Accept:    true,
		Signature: sig,
	}, nil
}

// MLDSAPubKeySource resolves a validator's independent ML-DSA-65 consensus
// public key at an epoch height.
type MLDSAPubKeySource interface {
	MLDSAPublicKey(nodeID ids.NodeID, epochHeight uint64) (*mldsa.PublicKey, bool)
}

// MLDSAPubKeyFunc adapts a function to an MLDSAPubKeySource.
type MLDSAPubKeyFunc func(nodeID ids.NodeID, epochHeight uint64) (*mldsa.PublicKey, bool)

// MLDSAPublicKey implements MLDSAPubKeySource.
func (f MLDSAPubKeyFunc) MLDSAPublicKey(nodeID ids.NodeID, epochHeight uint64) (*mldsa.PublicKey, bool) {
	return f(nodeID, epochHeight)
}

// PQValidatorMember is one entry in a deterministic PQ ML-DSA-65 validator set.
type PQValidatorMember struct {
	NodeID    ids.NodeID
	Weight    uint64
	PublicKey []byte
}

// HashPQValidatorSet computes the canonical SHA-256 commitment over sorted
// independent ML-DSA-65 consensus keys:
// `node_id(20) || weight(u64 BE) || len(pk)(u64 BE) || pk(1952)`.
// An empty set commits to ids.Empty.
func HashPQValidatorSet(members []PQValidatorMember) ids.ID {
	if len(members) == 0 {
		return ids.Empty
	}
	sorted := make([]PQValidatorMember, len(members))
	copy(sorted, members)
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].NodeID[:], sorted[j].NodeID[:]) < 0
	})
	h := sha256.New()
	var u64 [8]byte
	for i := range sorted {
		if i > 0 && sorted[i].NodeID == sorted[i-1].NodeID {
			continue
		}
		h.Write(sorted[i].NodeID[:])
		binary.BigEndian.PutUint64(u64[:], sorted[i].Weight)
		h.Write(u64[:])
		binary.BigEndian.PutUint64(u64[:], uint64(len(sorted[i].PublicKey)))
		h.Write(u64[:])
		h.Write(sorted[i].PublicKey)
	}
	var out ids.ID
	copy(out[:], h.Sum(nil))
	return out
}

// AssemblePQQuorumCert builds a version-4 pure ML-DSA-65 finality cert from
// collected signed ACCEPT votes. Refuses duplicate voters, non-accept votes,
// classical 96-byte BLS signatures, and non-3309-byte ML-DSA-65 signatures.
func AssemblePQQuorumCert(pos VotePosition, tier Finality, threshold uint32, votes []SignedVote) (*QuorumCert, error) {
	if tier != Nova && tier != Quasar {
		return nil, fmt.Errorf("%w: %s", ErrQCUnknownTier, tier)
	}
	if threshold == 0 {
		return nil, ErrQCThresholdZero
	}
	if len(votes) == 0 {
		return nil, ErrQCNoVotes
	}

	sorted := make([]SignedVote, 0, len(votes))
	seen := make(map[ids.NodeID]struct{}, len(votes))
	for i := range votes {
		v := votes[i]
		if !v.Accept {
			return nil, fmt.Errorf("%w: voter %s", ErrQCVoteNotAccept, v.NodeID)
		}
		if _, dup := seen[v.NodeID]; dup {
			return nil, fmt.Errorf("%w: voter %s", ErrQCNotStrictlyIncreasing, v.NodeID)
		}
		if len(v.Signature) == LegacyBLSSignatureLen {
			return nil, fmt.Errorf("%w: vote %d has 96-byte BLS signature", ErrQCPQClassicalRejected, i)
		}
		if len(v.Signature) != PQSignatureLen {
			return nil, fmt.Errorf("%w: vote %d len=%d want=%d", ErrQCPQSigLenInvalid, i, len(v.Signature), PQSignatureLen)
		}
		seen[v.NodeID] = struct{}{}
		cp := v
		cp.Signature = append([]byte(nil), v.Signature...)
		sorted = append(sorted, cp)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i].NodeID[:], sorted[j].NodeID[:]) < 0
	})
	if uint32(len(sorted)) < threshold {
		return nil, fmt.Errorf("%w: have %d need %d", ErrQCBelowThreshold, len(sorted), threshold)
	}

	return &QuorumCert{
		Version:   QuorumCertVersionPQ,
		Type:      QCFinality,
		Tier:      tier,
		Position:  pos,
		Threshold: threshold,
		Votes:     sorted,
	}, nil
}

// VerifyPQWeighted verifies a version-4 pure Post-Quantum ML-DSA-65 QuorumCert
// with chain-scoped domain binding, derived signer floor, minimum BFT committee
// (n >= 4 for Quasar), and strict > 2/3 signer stake (or > 1/2 for Nova).
//
// Fails closed on classical BLS12-381 v3 certs or 96-byte BLS signatures.
func (c *QuorumCert) VerifyPQWeighted(
	expectedChainID ids.ID,
	pubkeys MLDSAPubKeySource,
	stake StakeSource,
	epochHeight uint64,
) error {
	if c == nil {
		return ErrQCNil
	}
	if pubkeys == nil {
		return ErrQCPQPubKeySourceNil
	}
	if stake == nil {
		return fmt.Errorf("%w: stake source nil", ErrQCStakeBelowSupermajority)
	}
	if c.Position.ChainID != expectedChainID {
		return fmt.Errorf("%w: got %s want %s", ErrQCChainIDMismatch, c.Position.ChainID, expectedChainID)
	}
	if c.Version == QuorumCertVersion {
		return fmt.Errorf("%w: got historical v3 BLS cert", ErrQCPQClassicalRejected)
	}
	if c.Version != QuorumCertVersionPQ {
		return fmt.Errorf("%w: got %d want %d", ErrQCVersion, c.Version, QuorumCertVersionPQ)
	}
	if c.Type != QCFinality {
		return fmt.Errorf("%w: got %d want %d", ErrQCType, c.Type, QCFinality)
	}
	if c.Tier != Nova && c.Tier != Quasar {
		return fmt.Errorf("%w: tier=%s", ErrQCUnknownTier, c.Tier)
	}
	if c.Threshold == 0 {
		return ErrQCThresholdZero
	}
	if len(c.Votes) == 0 {
		return ErrQCNoVotes
	}

	msg := CanonicalPQVoteMessage(c.Position)
	ctx := []byte(PQVoteContext)

	var prev ids.NodeID
	havePrev := false
	for i := range c.Votes {
		v := &c.Votes[i]
		if havePrev && bytes.Compare(prev[:], v.NodeID[:]) >= 0 {
			return fmt.Errorf("%w: vote %d", ErrQCNotStrictlyIncreasing, i)
		}
		prev = v.NodeID
		havePrev = true
		if !v.Accept {
			return fmt.Errorf("%w: vote %d voter %s", ErrQCVoteNotAccept, i, v.NodeID)
		}
		if len(v.Signature) == LegacyBLSSignatureLen {
			return fmt.Errorf("%w: vote %d voter %s", ErrQCPQClassicalRejected, i, v.NodeID)
		}
		if len(v.Signature) != PQSignatureLen {
			return fmt.Errorf("%w: vote %d len=%d want=%d", ErrQCPQSigLenInvalid, i, len(v.Signature), PQSignatureLen)
		}
		pk, ok := pubkeys.MLDSAPublicKey(v.NodeID, epochHeight)
		if !ok || pk == nil {
			return fmt.Errorf("%w: unknown voter %s", ErrQCSigInvalid, v.NodeID)
		}
		if !pk.VerifySignatureCtx(msg, v.Signature, ctx) {
			return fmt.Errorf("%w: vote %d voter %s", ErrQCSigInvalid, i, v.NodeID)
		}
	}
	if uint32(len(c.Votes)) < c.Threshold {
		return fmt.Errorf("%w: have %d need %d", ErrQCBelowThreshold, len(c.Votes), c.Threshold)
	}

	if n := stake.SignerCount(epochHeight); n >= 1 {
		if floor := SignerFloor(c.Tier, n); int(c.Threshold) != floor {
			return fmt.Errorf("%w: cert declares %d, a set of %d signers derives %d for %s at epoch %d",
				ErrQCThresholdNotDerived, c.Threshold, n, floor, c.Tier, epochHeight)
		}
	}
	switch c.Tier {
	case Nova:
		return c.verifyNovaMajority(stake, epochHeight)
	case Quasar:
		return c.verifyQuasarSupermajority(stake, epochHeight)
	default:
		return fmt.Errorf("%w: tier=%s", ErrQCUnknownTier, c.Tier)
	}
}

// PQActivationPolicy governs the height-gated transition from historical
// BLS12-381 (version 3) to pure Post-Quantum ML-DSA-65 (version 4).
//
// When ActivationHeight is nil, PQ finality is HELD (historical BLS12-381 v3
// only). When ActivationHeight is set to H:
//   - Heights < H verify historical BLS12-381 v3 certificates (preserving chain history).
//   - Heights >= H REQUIRE pure ML-DSA-65 v4 certificates and reject classical BLS v3.
type PQActivationPolicy struct {
	ActivationHeight *uint64
}

// IsPQActive reports whether pure PQ finality is active at height.
func (p PQActivationPolicy) IsPQActive(height uint64) bool {
	return p.ActivationHeight != nil && height >= *p.ActivationHeight
}

// VerifyVersionedWeighted verifies c according to policy:
//   - Below activation height (or when held): verifies historical BLS12-381 v3.
//   - At or above activation height: requires pure ML-DSA-65 v4 and rejects BLS12-381 v3.
func (c *QuorumCert) VerifyVersionedWeighted(
	policy PQActivationPolicy,
	expectedChainID ids.ID,
	historicalVerifier VoteVerifier,
	pqPubKeys MLDSAPubKeySource,
	stake StakeSource,
	epochHeight uint64,
) error {
	if c == nil {
		return ErrQCNil
	}
	if policy.IsPQActive(c.Position.Height) {
		return c.VerifyPQWeighted(expectedChainID, pqPubKeys, stake, epochHeight)
	}
	if c.Version != QuorumCertVersion {
		return fmt.Errorf("%w: got %d want historical %d before PQ activation",
			ErrQCVersion, c.Version, QuorumCertVersion)
	}
	return c.VerifyWeightedForChain(expectedChainID, historicalVerifier, stake, epochHeight)
}

// CanonicalCoronaMessage builds the 228-byte domain-separated message signed by
// a Corona threshold finality certificate.
func CanonicalCoronaMessage(pos VotePosition) []byte {
	buf := make([]byte, 0, CoronaThresholdMessageLen)
	buf = append(buf, CoronaThresholdDomainTag...)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], QuorumCertVersionPQ)
	buf = append(buf, u16[:]...)
	buf = append(buf, byte(QCTypeCoronaThreshold))
	buf = append(buf, pos.ChainID[:]...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], pos.Height)
	buf = append(buf, u64[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], pos.Round)
	buf = append(buf, u32[:]...)

	canonicalID := pos.CanonicalID
	if canonicalID == ids.Empty {
		canonicalID = pos.BlockID
	}
	parentCanonicalID := pos.ParentCanonicalID
	if parentCanonicalID == ids.Empty {
		parentCanonicalID = pos.ParentID
	}
	buf = append(buf, canonicalID[:]...)
	buf = append(buf, parentCanonicalID[:]...)
	buf = append(buf, pos.ExecutionStateRoot[:]...)
	buf = append(buf, pos.PayloadRoot[:]...)
	buf = append(buf, pos.ValidatorSetRoot[:]...)
	buf = append(buf, 0x01)
	return buf
}

// CoronaVerifier verifies a Corona lattice threshold signature over
// CanonicalCoronaMessage(pos) for the ordered signer subset at epochHeight.
type CoronaVerifier interface {
	VerifyCorona(message []byte, signers []ids.NodeID, coronaSig []byte, epochHeight uint64) bool
}

// CoronaVerifierFunc adapts a function to a CoronaVerifier.
type CoronaVerifierFunc func(message []byte, signers []ids.NodeID, coronaSig []byte, epochHeight uint64) bool

// VerifyCorona implements CoronaVerifier.
func (f CoronaVerifierFunc) VerifyCorona(message []byte, signers []ids.NodeID, coronaSig []byte, epochHeight uint64) bool {
	return f(message, signers, coronaSig, epochHeight)
}

// CoronaThresholdCert is the canonical wire container for a pure post-quantum
// Corona lattice threshold finality certificate.
type CoronaThresholdCert struct {
	Version   uint16
	Type      QCType
	Tier      Finality
	Position  VotePosition
	Threshold uint32
	// Signers are the strictly-increasing distinct validator NodeIDs who
	// contributed threshold shares to CoronaSig.
	Signers []ids.NodeID
	// CoronaSig carries the canonical CORS-framed Corona threshold signature bytes.
	CoronaSig []byte
}

// AssembleCoronaThresholdCert constructs a canonical CoronaThresholdCert with
// strictly-increasing distinct signers and a CORS-framed Corona signature.
func AssembleCoronaThresholdCert(
	pos VotePosition,
	tier Finality,
	threshold uint32,
	signers []ids.NodeID,
	coronaSig []byte,
) (*CoronaThresholdCert, error) {
	if tier != Nova && tier != Quasar {
		return nil, fmt.Errorf("%w: %s", ErrQCUnknownTier, tier)
	}
	if threshold == 0 {
		return nil, ErrQCThresholdZero
	}
	if len(signers) == 0 {
		return nil, ErrQCNoVotes
	}
	if len(coronaSig) < len(CoronaCertMagic) || string(coronaSig[:len(CoronaCertMagic)]) != CoronaCertMagic {
		return nil, fmt.Errorf("%w: missing CORS magic", ErrCoronaSigInvalid)
	}
	sorted := make([]ids.NodeID, 0, len(signers))
	seen := make(map[ids.NodeID]struct{}, len(signers))
	for _, s := range signers {
		if _, dup := seen[s]; dup {
			return nil, fmt.Errorf("%w: duplicate signer %s", ErrQCNotStrictlyIncreasing, s)
		}
		seen[s] = struct{}{}
		sorted = append(sorted, s)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return bytes.Compare(sorted[i][:], sorted[j][:]) < 0
	})
	if uint32(len(sorted)) < threshold {
		return nil, fmt.Errorf("%w: have %d need %d", ErrQCBelowThreshold, len(sorted), threshold)
	}
	return &CoronaThresholdCert{
		Version:   QuorumCertVersionPQ,
		Type:      QCTypeCoronaThreshold,
		Tier:      tier,
		Position:  pos,
		Threshold: threshold,
		Signers:   sorted,
		CoronaSig: append([]byte(nil), coronaSig...),
	}, nil
}

// VerifyWeighted verifies a CoronaThresholdCert under the identical weighted
// quorum predicate (derived signer floor, MIN_BFT_COMMITTEE = 4 for Quasar,
// strict > 2/3 stake for Quasar or > 1/2 for Nova) and Corona signature check.
func (c *CoronaThresholdCert) VerifyWeighted(
	expectedChainID ids.ID,
	verifier CoronaVerifier,
	stake StakeSource,
	epochHeight uint64,
) error {
	if c == nil {
		return ErrQCNil
	}
	if verifier == nil {
		return ErrCoronaVerifierNil
	}
	if stake == nil {
		return fmt.Errorf("%w: stake source nil", ErrQCStakeBelowSupermajority)
	}
	if c.Position.ChainID != expectedChainID {
		return fmt.Errorf("%w: got %s want %s", ErrQCChainIDMismatch, c.Position.ChainID, expectedChainID)
	}
	if c.Version != QuorumCertVersionPQ {
		return fmt.Errorf("%w: got %d want %d", ErrQCVersion, c.Version, QuorumCertVersionPQ)
	}
	if c.Type != QCTypeCoronaThreshold {
		return fmt.Errorf("%w: got %d want %d", ErrQCType, c.Type, QCTypeCoronaThreshold)
	}
	if c.Tier != Nova && c.Tier != Quasar {
		return fmt.Errorf("%w: tier=%s", ErrQCUnknownTier, c.Tier)
	}
	if c.Threshold == 0 {
		return ErrQCThresholdZero
	}
	if len(c.Signers) == 0 {
		return ErrQCNoVotes
	}
	if len(c.CoronaSig) < len(CoronaCertMagic) || string(c.CoronaSig[:len(CoronaCertMagic)]) != CoronaCertMagic {
		return fmt.Errorf("%w: missing CORS magic", ErrCoronaSigInvalid)
	}
	for i := range c.Signers {
		if i > 0 && bytes.Compare(c.Signers[i-1][:], c.Signers[i][:]) >= 0 {
			return fmt.Errorf("%w: signer %d", ErrQCNotStrictlyIncreasing, i)
		}
	}
	if uint32(len(c.Signers)) < c.Threshold {
		return fmt.Errorf("%w: have %d need %d", ErrQCBelowThreshold, len(c.Signers), c.Threshold)
	}

	n := stake.SignerCount(epochHeight)
	if n < 1 {
		return fmt.Errorf("%w: unresolved validator set (n=%d)", ErrQCBelowThreshold, n)
	}
	if floor := SignerFloor(c.Tier, n); int(c.Threshold) != floor {
		return fmt.Errorf("%w: cert declares %d, derived %d for n=%d",
			ErrQCThresholdNotDerived, c.Threshold, floor, n)
	}
	signerStake := stake.SignerStake(epochHeight)
	if signerStake == 0 {
		return fmt.Errorf("%w: zero signer stake", ErrQCStakeBelowSupermajority)
	}
	var votedStake uint64
	for _, nodeID := range c.Signers {
		w := stake.Weight(nodeID, epochHeight)
		if w == 0 {
			return fmt.Errorf("%w: unknown or zero-weight signer %s", ErrQCSigInvalid, nodeID)
		}
		sum, err := math.Add[uint64](votedStake, w)
		if err != nil {
			return err
		}
		votedStake = sum
	}
	switch c.Tier {
	case Nova:
		if len(c.Signers) < SignerFloor(Nova, n) {
			return ErrQCBelowThreshold
		}
		if votedStake <= config.HalfStakeFloor(signerStake) {
			return ErrQCStakeBelowMajority
		}
	case Quasar:
		if n < minBFTCommittee {
			return fmt.Errorf("%w: need at least %d signers, got %d", ErrQCBelowThreshold, minBFTCommittee, n)
		}
		if len(c.Signers) < SignerFloor(Quasar, n) {
			return ErrQCBelowThreshold
		}
		if votedStake <= config.TwoThirdsStakeFloor(signerStake) {
			return ErrQCStakeBelowSupermajority
		}
	default:
		return ErrQCUnknownTier
	}

	msg := CanonicalCoronaMessage(c.Position)
	if !verifier.VerifyCorona(msg, c.Signers, c.CoronaSig, epochHeight) {
		return ErrCoronaSigInvalid
	}
	return nil
}

// MarshalBinary encodes CoronaThresholdCert deterministically (big-endian, CORS-prefixed).
func (c *CoronaThresholdCert) MarshalBinary() ([]byte, error) {
	if c == nil {
		return nil, ErrQCNil
	}
	buf := make([]byte, 0, 4+qcHeaderSize+len(c.Signers)*ids.NodeIDLen+4+len(c.CoronaSig))
	buf = append(buf, CoronaCertMagic...)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], c.Version)
	buf = append(buf, u16[:]...)
	buf = append(buf, byte(c.Type))
	buf = append(buf, byte(c.Tier))
	buf = append(buf, c.Position.ChainID[:]...)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], c.Position.Height)
	buf = append(buf, u64[:]...)
	var u32 [4]byte
	binary.BigEndian.PutUint32(u32[:], c.Position.Round)
	buf = append(buf, u32[:]...)
	buf = append(buf, c.Position.BlockID[:]...)
	buf = append(buf, c.Position.ParentID[:]...)
	buf = append(buf, c.Position.CanonicalID[:]...)
	buf = append(buf, c.Position.ParentCanonicalID[:]...)
	buf = append(buf, c.Position.ExecutionStateRoot[:]...)
	buf = append(buf, c.Position.PayloadRoot[:]...)
	buf = append(buf, c.Position.ValidatorSetRoot[:]...)
	binary.BigEndian.PutUint32(u32[:], c.Threshold)
	buf = append(buf, u32[:]...)
	binary.BigEndian.PutUint32(u32[:], uint32(len(c.Signers)))
	buf = append(buf, u32[:]...)
	for i := range c.Signers {
		buf = append(buf, c.Signers[i][:]...)
	}
	binary.BigEndian.PutUint32(u32[:], uint32(len(c.CoronaSig)))
	buf = append(buf, u32[:]...)
	buf = append(buf, c.CoronaSig...)
	return buf, nil
}

// UnmarshalCoronaThresholdCert decodes a CORS-framed CoronaThresholdCert strictly.
func UnmarshalCoronaThresholdCert(data []byte) (*CoronaThresholdCert, error) {
	if len(data) < 4 || string(data[:4]) != CoronaCertMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrCoronaWireCorrupt)
	}
	r := &qcWireReader{buf: data[4:]}
	c := &CoronaThresholdCert{}
	var err error
	if c.Version, err = r.u16(); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	t8, err := r.u8()
	if err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	c.Type = QCType(t8)
	tier8, err := r.u8()
	if err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	c.Tier = Finality(tier8)
	if err = r.readIDInto(&c.Position.ChainID); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if c.Position.Height, err = r.u64(); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if c.Position.Round, err = r.u32(); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.BlockID); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.ParentID); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.CanonicalID); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.ParentCanonicalID); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.ExecutionStateRoot); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.PayloadRoot); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if err = r.readIDInto(&c.Position.ValidatorSetRoot); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if c.Threshold, err = r.u32(); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	signerCount, err := r.u32()
	if err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if uint64(signerCount)*uint64(ids.NodeIDLen) > uint64(len(r.buf)) {
		return nil, fmt.Errorf("%w: signer_count exceeds buffer", ErrCoronaWireCorrupt)
	}
	c.Signers = make([]ids.NodeID, signerCount)
	for i := uint32(0); i < signerCount; i++ {
		if err = r.readNodeIDInto(&c.Signers[i]); err != nil {
			return nil, ErrCoronaWireCorrupt
		}
	}
	if c.CoronaSig, err = r.lenPrefixed(); err != nil {
		return nil, ErrCoronaWireCorrupt
	}
	if len(r.buf) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrCoronaWireCorrupt, len(r.buf))
	}
	return c, nil
}
