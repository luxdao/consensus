// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// cert_bls_agg.go — chain-scoped QuorumCert verification and canonical BLS12-381
// aggregate verification (RFC 9380 NUL DST: BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_).
//
// Provides byte-identical verification semantics across Go, Rust, and C++:
//   - Chain-scoped domain binding (cert.Position.ChainID == expectedChainID)
//   - VoteBinding enforcement (ExecutionStateRoot matches Transport or Executed policy)
//   - Strict > 2/3 signer stake weight + minimum BFT committee + derived signer floor
//   - Canonical BLS12-381 G1/G2 aggregate signature verification
package chain

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/ids"
)

var (
	// ErrQCChainIDMismatch is returned when a cert's bound ChainID does not match
	// the expected chain domain (cross-chain replay protection).
	ErrQCChainIDMismatch = errors.New("chain: quorum cert chain ID mismatch")
	// ErrQCStateRootMismatch is returned when a cert's ExecutionStateRoot does not
	// match the expected root under the active VoteBindingPolicy.
	ErrQCStateRootMismatch = errors.New("chain: quorum cert execution state root mismatch")
	// ErrQCBLSAggregateInvalid is returned when BLS12-381 public key or signature
	// aggregation or aggregate pairing verification fails.
	ErrQCBLSAggregateInvalid = errors.New("chain: quorum cert BLS12-381 aggregate signature invalid")
	// ErrQCPubKeySourceNil is returned when VerifyBLSAggregateWeighted is called with a nil key source.
	ErrQCPubKeySourceNil = errors.New("chain: BLS public key source is nil; fail closed")
)

// BLSPubKeySource resolves a validator's canonical BLS12-381 G1 public key at an epoch height.
type BLSPubKeySource interface {
	PublicKey(nodeID ids.NodeID, epochHeight uint64) (*bls.PublicKey, bool)
}

// BLSPubKeyFunc adapts a function to a BLSPubKeySource.
type BLSPubKeyFunc func(nodeID ids.NodeID, epochHeight uint64) (*bls.PublicKey, bool)

// PublicKey implements BLSPubKeySource.
func (f BLSPubKeyFunc) PublicKey(nodeID ids.NodeID, epochHeight uint64) (*bls.PublicKey, bool) {
	return f(nodeID, epochHeight)
}

// VerifyBinding verifies that c is bound to expectedChainID and that its
// ExecutionStateRoot matches policy.EffectiveStateRoot(height, expectedExecutedRoot).
func (c *QuorumCert) VerifyBinding(expectedChainID ids.ID, policy VoteBindingPolicy, expectedExecutedRoot ids.ID) error {
	if c == nil {
		return ErrQCNil
	}
	if c.Position.ChainID != expectedChainID {
		return fmt.Errorf("%w: got %s want %s", ErrQCChainIDMismatch, c.Position.ChainID, expectedChainID)
	}
	wantRoot := policy.EffectiveStateRoot(c.Position.Height, expectedExecutedRoot)
	if c.Position.ExecutionStateRoot != wantRoot {
		return fmt.Errorf("%w: binding=%s got %s want %s",
			ErrQCStateRootMismatch, policy.Effective(c.Position.Height), c.Position.ExecutionStateRoot, wantRoot)
	}
	return nil
}

// VerifyWeightedForChain enforces chain-scoped domain binding in addition to
// the full weighted quorum predicate (VerifyWeighted).
func (c *QuorumCert) VerifyWeightedForChain(
	expectedChainID ids.ID,
	verifier VoteVerifier,
	stake StakeSource,
	epochHeight uint64,
) error {
	if c == nil {
		return ErrQCNil
	}
	if c.Position.ChainID != expectedChainID {
		return fmt.Errorf("%w: got %s want %s", ErrQCChainIDMismatch, c.Position.ChainID, expectedChainID)
	}
	return c.VerifyWeighted(verifier, stake, epochHeight)
}

// AggregateBLSSignature aggregates the cert's per-voter compressed 96-byte
// BLS12-381 G2 signatures into one canonical 96-byte aggregate signature.
func (c *QuorumCert) AggregateBLSSignature() ([]byte, error) {
	if c == nil {
		return nil, ErrQCNil
	}
	if len(c.Votes) == 0 {
		return nil, ErrQCNoVotes
	}
	sigs := make([]*bls.Signature, 0, len(c.Votes))
	for i := range c.Votes {
		sig, err := bls.SignatureFromBytes(c.Votes[i].Signature)
		if err != nil || sig == nil {
			return nil, fmt.Errorf("%w: vote %d signature decode failed", ErrQCBLSAggregateInvalid, i)
		}
		sigs = append(sigs, sig)
	}
	agg, err := bls.AggregateSignatures(sigs)
	if err != nil || agg == nil {
		return nil, fmt.Errorf("%w: %v", ErrQCBLSAggregateInvalid, err)
	}
	return bls.SignatureToBytes(agg), nil
}

// VerifyBLSAggregateWeighted verifies c using one canonical BLS12-381 aggregate
// pairing (FastAggregateVerify over the common CanonicalVoteMessage) together
// with chain-scoped domain binding, derived authority, and strict > 2/3 stake
// supermajority (or > 1/2 for Nova).
//
// If aggSigBytes is nil, the aggregate signature is formed directly from c.Votes.
// Every signer in c.Votes must resolve to a valid BLS12-381 G1 public key in
// pubkeys; an unknown signer fails closed.
func (c *QuorumCert) VerifyBLSAggregateWeighted(
	expectedChainID ids.ID,
	pubkeys BLSPubKeySource,
	stake StakeSource,
	epochHeight uint64,
	aggSigBytes []byte,
) error {
	if c == nil {
		return ErrQCNil
	}
	if pubkeys == nil {
		return ErrQCPubKeySourceNil
	}
	if stake == nil {
		return fmt.Errorf("%w: stake source nil", ErrQCStakeBelowSupermajority)
	}
	if c.Position.ChainID != expectedChainID {
		return fmt.Errorf("%w: got %s want %s", ErrQCChainIDMismatch, c.Position.ChainID, expectedChainID)
	}
	if c.Version != QuorumCertVersion {
		return fmt.Errorf("%w: got %d want %d", ErrQCVersion, c.Version, QuorumCertVersion)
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

	pks := make([]*bls.PublicKey, 0, len(c.Votes))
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
		pk, ok := pubkeys.PublicKey(v.NodeID, epochHeight)
		if !ok || pk == nil {
			return fmt.Errorf("%w: unknown voter %s", ErrQCSigInvalid, v.NodeID)
		}
		pks = append(pks, pk)
	}
	if uint32(len(c.Votes)) < c.Threshold {
		return fmt.Errorf("%w: have %d need %d", ErrQCBelowThreshold, len(c.Votes), c.Threshold)
	}

	if aggSigBytes == nil {
		var err error
		aggSigBytes, err = c.AggregateBLSSignature()
		if err != nil {
			return err
		}
	}
	aggSig, err := bls.SignatureFromBytes(aggSigBytes)
	if err != nil || aggSig == nil {
		return fmt.Errorf("%w: aggregate signature decode failed", ErrQCBLSAggregateInvalid)
	}
	aggPK, err := bls.AggregatePublicKeys(pks)
	if err != nil || aggPK == nil {
		return fmt.Errorf("%w: aggregate public key failed: %v", ErrQCBLSAggregateInvalid, err)
	}
	msg := CanonicalVoteMessage(c.Position)
	if !bls.Verify(aggPK, aggSig, msg) {
		return fmt.Errorf("%w: aggregate pairing rejected", ErrQCSigInvalid)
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
