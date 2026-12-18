// Copyright (C) 2025-2026, Lux Industries Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// LP-4015 Q-Chain Pulsar-65 finality helpers:
//   - Canonical transcript customization constant (`QUASAR-Q-BLOCK-V1`) and
//     in-band protocol tag (`Q-Chain`), locked by commit 1588910a3 and
//     TestF74_QBlock_TranscriptBindsEveryAxis.
//   - SHA3-384 Z-Chain EpochCommitment root & ML-DSA-65 group public key hash
//     (48 bytes, meeting LP-4015 MinHashOutputBits: 384).
//   - Unmodified FIPS 204 ML-DSA-65 Verifier for Pulsar-65 threshold signatures.
//   - Explicit LP-4015 compliance gate rejecting individual validator signature
//     arrays or other excluded identity payloads inside Q-Blocks.

package quasar

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/sha3"
)

const (
	// QBlockTranscriptCustomization is the canonical SP 800-185 cSHAKE256
	// customization string for LP-4015 / HIP-0079 Q-Block TupleHash256
	// transcripts. Exported so cross-language conformance generators and
	// verifiers reference the exact live Go constant.
	QBlockTranscriptCustomization = qBlockTranscriptCustomization

	// QBlockProtocolTag is the canonical in-band leading TupleHash256 part.
	QBlockProtocolTag = qBlockProtocolTag

	// EpochCommitmentDomainTag is the domain separator for the 48-byte
	// SHA3-384 Z-Chain EpochCommitment root.
	EpochCommitmentDomainTag = "QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1"

	// Pulsar65PublicKeySize is the exact FIPS 204 ML-DSA-65 public key size.
	Pulsar65PublicKeySize = mldsa65.PublicKeySize

	// Pulsar65SignatureSize is the exact FIPS 204 ML-DSA-65 signature size.
	Pulsar65SignatureSize = mldsa65.SignatureSize
)

// ErrQBlockIndividualSignaturesForbidden is returned when a Q-Block payload
// carries individual validator signatures or other LP-4015 excluded fields
// (validator pubkeys, per-validator attestations, raw DKG messages, or
// non-epoch Z-Chain proof bytes).
var ErrQBlockIndividualSignaturesForbidden = errors.New(
	"qblock: LP-4015 prohibits individual validator signatures and identity blobs inside Q-blocks")

// Hash returns the canonical 32-byte Q-Block identifier: SHA3-256 over the
// deterministic wire encoding returned by Marshal(). Used as the
// ParentQBlockHash of the next height for parent-root continuity.
func (b *QBlock) Hash() ([32]byte, error) {
	raw, err := b.Marshal()
	if err != nil {
		return [32]byte{}, err
	}
	return sha3.Sum256(raw), nil
}

// GroupPublicKeyHash384 returns the canonical 48-byte SHA3-384 commitment
// over a raw FIPS 204 ML-DSA-65 Pulsar-65 group public key.
func GroupPublicKeyHash384(pubKey []byte) [48]byte {
	return sha3.Sum384(pubKey)
}

// CommitmentRoot returns the canonical 48-byte SHA3-384 digest binding every
// Z-Chain EpochCommitment root under EpochCommitmentDomainTag.
func (e EpochCommitment) CommitmentRoot() [48]byte {
	h := sha3.New384()
	_, _ = h.Write([]byte(EpochCommitmentDomainTag))
	_, _ = h.Write(e.ZChainStateRoot[:])
	_, _ = h.Write(e.ValidatorSetRoot[:])
	_, _ = h.Write(e.CommitteeRoot[:])
	_, _ = h.Write(e.DKGTranscriptRoot[:])
	_, _ = h.Write(e.GroupPublicKeyHash[:])
	var out [48]byte
	h.Sum(out[:0])
	return out
}

// Pulsar65MLDSAVerifier verifies Pulsar-65 threshold signatures against pinned
// epoch group public keys using unmodified FIPS 204 ML-DSA-65 (mldsa65.Verify).
type Pulsar65MLDSAVerifier struct {
	keys map[[32]byte]*mldsa65.PublicKey
}

// NewPulsar65MLDSAVerifier constructs an empty FIPS 204 Pulsar-65 verifier.
func NewPulsar65MLDSAVerifier() *Pulsar65MLDSAVerifier {
	return &Pulsar65MLDSAVerifier{
		keys: make(map[[32]byte]*mldsa65.PublicKey),
	}
}

// RegisterGroupPublicKey registers a 1952-byte FIPS 204 ML-DSA-65 group public
// key and returns its canonical 48-byte SHA3-384 hash.
func (v *Pulsar65MLDSAVerifier) RegisterGroupPublicKey(rawPK []byte) ([48]byte, error) {
	if len(rawPK) != mldsa65.PublicKeySize {
		return [48]byte{}, fmt.Errorf("qblock: invalid ML-DSA-65 group public key length %d (want %d)",
			len(rawPK), mldsa65.PublicKeySize)
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(rawPK); err != nil {
		return [48]byte{}, fmt.Errorf("qblock: unmarshal ML-DSA-65 group public key: %w", err)
	}
	h48 := GroupPublicKeyHash384(rawPK)
	var key32 [32]byte
	copy(key32[:], h48[:32])
	v.keys[key32] = &pk
	return h48, nil
}

// Verify runs unmodified FIPS 204 ML-DSA-65 verification with empty context
// over transcriptHash under the registered group public key identified by
// groupPubKeyHash.
func (v *Pulsar65MLDSAVerifier) Verify(transcriptHash [32]byte, sig []byte, groupPubKeyHash [32]byte) bool {
	if v == nil || len(sig) != mldsa65.SignatureSize {
		return false
	}
	pk, ok := v.keys[groupPubKeyHash]
	if !ok || pk == nil {
		return false
	}
	return mldsa65.Verify(pk, transcriptHash[:], nil, sig)
}

// forbiddenQBlockJSONKeys lists JSON keys that LP-4015 §Compliance explicitly
// excludes from Q-Blocks (individual validator signatures, raw validator public
// keys, DKG ceremony transcripts, per-validator attestations, and inline
// Z-Chain proof blobs).
var forbiddenQBlockJSONKeys = []string{
	"validator_signatures",
	"validatorSignatures",
	"individual_signatures",
	"individualSignatures",
	"signatures",
	"validator_public_keys",
	"validatorPublicKeys",
	"dkg_messages",
	"dkgMessages",
	"attestations",
	"zchain_proof",
	"zchainProof",
}

// RejectForbiddenQBlockJSONFields enforces LP-4015 §Compliance on JSON Q-Block
// payloads before signature verification. Any Q-Block JSON carrying individual
// validator signature arrays or excluded identity blobs is refused.
func RejectForbiddenQBlockJSONFields(raw []byte) error {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return fmt.Errorf("qblock: malformed json: %w", err)
	}
	for _, key := range forbiddenQBlockJSONKeys {
		if _, present := obj[key]; present {
			return fmt.Errorf("%w: forbidden field %q", ErrQBlockIndividualSignaturesForbidden, key)
		}
	}
	return nil
}
