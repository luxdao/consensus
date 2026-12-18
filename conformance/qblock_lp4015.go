// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// qblock_lp4015.go — deterministic LP-4015 Q-Block conformance vector builder.
//
// Emits golden JSON vectors read directly from the live Go definitions in
// protocol/quasar/qblock.go (TupleHash256 over 23 axes with customization
// "QUASAR-Q-BLOCK-V1" and in-band protocol tag "Q-Chain"), SHA3-384 Z-Chain
// EpochCommitment roots, unmodified FIPS 204 ML-DSA-65 Pulsar-65 threshold
// signatures, tamper/epoch/policy refusals, and explicit rejection of
// individual-validator-signature arrays inside Q-Blocks.
//
// Go, Rust, and C++ verifiers MUST validate the exact same
// conformance/qblock_lp4015_vectors.json file byte-for-byte.

package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"lux.network/consensus/config"
	"lux.network/consensus/protocol/quasar"
)

// QBlockLP4015Vectors is the cross-language LP-4015 conformance vector suite.
type QBlockLP4015Vectors struct {
	Standard              string                     `json:"standard"`
	Customization         string                     `json:"customization"`
	ProtocolTag           string                     `json:"protocol_tag"`
	EpochCommitmentDomain string                     `json:"epoch_commitment_domain"`
	FIPS204Context        string                     `json:"fips204_context"`
	GroupPublicKeySeedHex string                     `json:"group_public_key_seed_hex"`
	GroupPublicKeyHex     string                     `json:"group_public_key_hex"`
	GroupPublicKeyHashHex string                     `json:"group_public_key_hash_hex"`
	EpochCommitment       QBlockEpochCommitmentVec   `json:"epoch_commitment"`
	Cases                 []QBlockConformanceCaseVec `json:"cases"`
}

// QBlockEpochCommitmentVec pins the Z-Chain epoch roots shared by valid cases.
type QBlockEpochCommitmentVec struct {
	Epoch                 uint64 `json:"epoch"`
	ZChainStateRootHex    string `json:"zchain_state_root_hex"`
	ValidatorSetRootHex   string `json:"validator_set_root_hex"`
	CommitteeRootHex      string `json:"committee_root_hex"`
	DKGTranscriptRootHex  string `json:"dkg_transcript_root_hex"`
	GroupPublicKeyHashHex string `json:"group_public_key_hash_hex"`
	CommitmentRootHex     string `json:"commitment_root_hex"`
}

// QBlockFieldsVec carries every Q-Block header/envelope field explicitly so
// foreign implementations can verify both wire decoding and direct field
// construction against the canonical TupleHash256 transcript.
type QBlockFieldsVec struct {
	Version                   uint16 `json:"version"`
	ProfileID                 uint32 `json:"profile_id"`
	NetworkID                 uint32 `json:"network_id"`
	ChainID                   uint32 `json:"chain_id"`
	Height                    string `json:"height"`
	RoundOrView               uint32 `json:"round_or_view"`
	ParentQBlockHashHex       string `json:"parent_qblock_hash_hex"`
	StateRootHex              string `json:"state_root_hex"`
	ZChainStateRootHex        string `json:"zchain_state_root_hex"`
	ValidatorSetRootHex       string `json:"validator_set_root_hex"`
	CommitteeRootHex          string `json:"committee_root_hex"`
	DKGTranscriptRootHex      string `json:"dkg_transcript_root_hex"`
	GroupPublicKeyHashHex     string `json:"group_public_key_hash_hex"`
	PayloadRootHex            string `json:"payload_root_hex"`
	DARootHex                 string `json:"da_root_hex"`
	SignerBitmapCommitmentHex string `json:"signer_bitmap_commitment_hex"`
	HashSuiteID               uint8  `json:"hash_suite_id"`
	IdentitySchemeID          uint8  `json:"identity_scheme_id"`
	FinalitySchemeID          uint8  `json:"finality_scheme_id"`
	ProofPolicyID             uint8  `json:"proof_policy_id"`
	ProofBackendID            uint8  `json:"proof_backend_id"`
	ProofFormatID             uint8  `json:"proof_format_id"`
	VerifierID                uint16 `json:"verifier_id"`
	PulsarSignatureHex        string `json:"pulsar_threshold_signature_hex"`
}

// QBlockConformanceCaseVec is one deterministic accept/reject test vector.
type QBlockConformanceCaseVec struct {
	Name              string           `json:"name"`
	Description       string           `json:"description"`
	ChainTipHashHex   string           `json:"chain_tip_hash_hex"`
	Block             *QBlockFieldsVec `json:"block,omitempty"`
	WireHex           string           `json:"wire_hex,omitempty"`
	TranscriptHashHex string           `json:"transcript_hash_hex,omitempty"`
	QBlockHashHex     string           `json:"qblock_hash_hex,omitempty"`
	RawJSON           json.RawMessage  `json:"raw_json,omitempty"`
	Accept            bool             `json:"accept"`
	ExpectedError     string           `json:"expected_error,omitempty"`
}

func fill32(b byte) [32]byte {
	var out [32]byte
	for i := range out {
		out[i] = b + byte(i)
	}
	return out
}

func fill48(b byte) [48]byte {
	var out [48]byte
	for i := range out {
		out[i] = b + byte(i)
	}
	return out
}

func signQBlockDeterministic(sk *mldsa65.PrivateKey, b *quasar.QBlock) []byte {
	digest := b.TranscriptHash()
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, digest[:], nil, false, sig); err != nil {
		panic(fmt.Sprintf("mldsa65.SignTo: %v", err))
	}
	return sig
}

func qblockToVec(b *quasar.QBlock) *QBlockFieldsVec {
	return &QBlockFieldsVec{
		Version:                   b.Version,
		ProfileID:                 b.ProfileID,
		NetworkID:                 b.NetworkID,
		ChainID:                   b.ChainID,
		Height:                    fmt.Sprintf("%d", b.Height),
		RoundOrView:               b.RoundOrView,
		ParentQBlockHashHex:       hex.EncodeToString(b.ParentQBlockHash[:]),
		StateRootHex:              hex.EncodeToString(b.StateRoot[:]),
		ZChainStateRootHex:        hex.EncodeToString(b.ZChainStateRoot[:]),
		ValidatorSetRootHex:       hex.EncodeToString(b.ValidatorSetRoot[:]),
		CommitteeRootHex:          hex.EncodeToString(b.CommitteeRoot[:]),
		DKGTranscriptRootHex:      hex.EncodeToString(b.DKGTranscriptRoot[:]),
		GroupPublicKeyHashHex:     hex.EncodeToString(b.GroupPublicKeyHash[:]),
		PayloadRootHex:            hex.EncodeToString(b.PayloadRoot[:]),
		DARootHex:                 hex.EncodeToString(b.DARoot[:]),
		SignerBitmapCommitmentHex: hex.EncodeToString(b.SignerBitmapCommitment[:]),
		HashSuiteID:               uint8(b.HashSuiteID),
		IdentitySchemeID:          uint8(b.IdentitySchemeID),
		FinalitySchemeID:          uint8(b.FinalitySchemeID),
		ProofPolicyID:             uint8(b.ProofPolicyID),
		ProofBackendID:            uint8(b.ProofBackendID),
		ProofFormatID:             uint8(b.ProofFormatID),
		VerifierID:                uint16(b.VerifierID),
		PulsarSignatureHex:        hex.EncodeToString(b.PulsarMThresholdSignature),
	}
}

// BuildQBlockLP4015Vectors produces the deterministic LP-4015 golden vector
// suite directly from the live Go Q-Block implementation.
func BuildQBlockLP4015Vectors() QBlockLP4015Vectors {
	var seed [mldsa65.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pk, sk := mldsa65.NewKeyFromSeed(&seed)
	pkBytes, err := pk.MarshalBinary()
	if err != nil {
		panic(fmt.Sprintf("pk.MarshalBinary: %v", err))
	}
	groupPKHash := quasar.GroupPublicKeyHash384(pkBytes)

	epoch := quasar.EpochCommitment{
		ZChainStateRoot:    fill48(0x10),
		ValidatorSetRoot:   fill48(0x20),
		CommitteeRoot:      fill48(0x30),
		DKGTranscriptRoot:  fill48(0x40),
		GroupPublicKeyHash: groupPKHash,
	}
	epochRoot := epoch.CommitmentRoot()

	genesisParent := fill32(0x01)

	makeValid := func(height uint64, round uint32, parent [32]byte, stateSeed byte) *quasar.QBlock {
		b := &quasar.QBlock{
			Version:                0x0001,
			ProfileID:              uint32(config.ProfileStrictPQ),
			NetworkID:              96369,
			ChainID:                1,
			Height:                 height,
			RoundOrView:            round,
			ParentQBlockHash:       parent,
			StateRoot:              fill48(stateSeed),
			ZChainStateRoot:        epoch.ZChainStateRoot,
			ValidatorSetRoot:       epoch.ValidatorSetRoot,
			CommitteeRoot:          epoch.CommitteeRoot,
			DKGTranscriptRoot:      epoch.DKGTranscriptRoot,
			GroupPublicKeyHash:     epoch.GroupPublicKeyHash,
			PayloadRoot:            fill48(stateSeed + 0x11),
			DARoot:                 fill48(stateSeed + 0x22),
			ProofPolicyID:          config.ProofPolicySTARKFRISHA3PQ,
			ProofBackendID:         config.ProofBackendP3QSTARKFRISHA3,
			ProofFormatID:          config.ProofFormatP3QBinaryV1,
			VerifierID:             config.VerifierP3QSTARKFRISHA3PQ,
			HashSuiteID:            config.HashSuiteSHA3NIST,
			IdentitySchemeID:       config.IdentitySchemeMLDSA65,
			FinalitySchemeID:       config.SigSchemePulsar65,
			SignerBitmapCommitment: fill48(0xA0),
		}
		b.PulsarMThresholdSignature = signQBlockDeterministic(sk, b)
		return b
	}

	// Case 1: valid height-1 Strict-PQ Pulsar-65 Q-Block.
	b1 := makeValid(1, 0, genesisParent, 0x50)
	wire1, err := b1.Marshal()
	if err != nil {
		panic(err)
	}
	hash1, err := b1.Hash()
	if err != nil {
		panic(err)
	}
	th1 := b1.TranscriptHash()

	// Case 2: valid height-2 Q-Block chained directly onto Case 1's QBlockHash.
	b2 := makeValid(2, 1, hash1, 0x60)
	wire2, err := b2.Marshal()
	if err != nil {
		panic(err)
	}
	hash2, err := b2.Hash()
	if err != nil {
		panic(err)
	}
	th2 := b2.TranscriptHash()

	// Case 3: tampered Pulsar-65 threshold signature (1 bit flipped).
	bTamperedSig := *b1
	bTamperedSig.PulsarMThresholdSignature = append([]byte(nil), b1.PulsarMThresholdSignature...)
	bTamperedSig.PulsarMThresholdSignature[0] ^= 0x01
	wireTamperedSig, _ := bTamperedSig.Marshal()
	hashTamperedSig, _ := bTamperedSig.Hash()
	thTamperedSig := bTamperedSig.TranscriptHash()

	// Case 4: tampered state_root keeping Case 1's signature (proves transcript binding).
	bTamperedRoot := *b1
	bTamperedRoot.StateRoot[47] ^= 0x01
	bTamperedRoot.PulsarMThresholdSignature = append([]byte(nil), b1.PulsarMThresholdSignature...)
	wireTamperedRoot, _ := bTamperedRoot.Marshal()
	hashTamperedRoot, _ := bTamperedRoot.Hash()
	thTamperedRoot := bTamperedRoot.TranscriptHash()

	// Case 5: wrong Z-Chain epoch commitment (validly signed for the mismatched root;
	// MUST fail epoch commitment check before signature verification).
	bWrongEpoch := *b1
	bWrongEpoch.ZChainStateRoot[0] ^= 0xFF
	bWrongEpoch.PulsarMThresholdSignature = signQBlockDeterministic(sk, &bWrongEpoch)
	wireWrongEpoch, _ := bWrongEpoch.Marshal()
	hashWrongEpoch, _ := bWrongEpoch.Hash()
	thWrongEpoch := bWrongEpoch.TranscriptHash()

	// Case 6: forbidden classical proof policy (0x80 Groth16BN254Forbid).
	bForbiddenProof := *b1
	bForbiddenProof.ProofPolicyID = config.ProofPolicyGroth16BN254Forbid
	bForbiddenProof.PulsarMThresholdSignature = signQBlockDeterministic(sk, &bForbiddenProof)
	wireForbiddenProof, _ := bForbiddenProof.Marshal()
	hashForbiddenProof, _ := bForbiddenProof.Hash()
	thForbiddenProof := bForbiddenProof.TranscriptHash()

	// Case 7: LP-4015 forbidden individual validator signature array in JSON Q-Block.
	forbiddenJSON := json.RawMessage(`{"version":1,"height":1,"validator_signatures":[{"validator":"0x0102030405060708090a0b0c0d0e0f1011121314","signature":"0xdeadbeef"}]}`)

	// Case 8: LP-4015 forbidden appended individual validator signature bytes after
	// the single Pulsar-65 threshold signature on the wire.
	wireWithTrailing := append(append([]byte(nil), wire1...), bytes.Repeat([]byte{0xEE}, 64)...)

	return QBlockLP4015Vectors{
		Standard:              "LP-4015",
		Customization:         quasar.QBlockTranscriptCustomization,
		ProtocolTag:           quasar.QBlockProtocolTag,
		EpochCommitmentDomain: quasar.EpochCommitmentDomainTag,
		FIPS204Context:        "",
		GroupPublicKeySeedHex: hex.EncodeToString(seed[:]),
		GroupPublicKeyHex:     hex.EncodeToString(pkBytes),
		GroupPublicKeyHashHex: hex.EncodeToString(groupPKHash[:]),
		EpochCommitment: QBlockEpochCommitmentVec{
			Epoch:                 1,
			ZChainStateRootHex:    hex.EncodeToString(epoch.ZChainStateRoot[:]),
			ValidatorSetRootHex:   hex.EncodeToString(epoch.ValidatorSetRoot[:]),
			CommitteeRootHex:      hex.EncodeToString(epoch.CommitteeRoot[:]),
			DKGTranscriptRootHex:  hex.EncodeToString(epoch.DKGTranscriptRoot[:]),
			GroupPublicKeyHashHex: hex.EncodeToString(epoch.GroupPublicKeyHash[:]),
			CommitmentRootHex:     hex.EncodeToString(epochRoot[:]),
		},
		Cases: []QBlockConformanceCaseVec{
			{
				Name:              "valid_strict_pq_pulsar65",
				Description:       "Canonical LP-4015 height-1 Q-Block under Strict-PQ with valid unmodified FIPS 204 ML-DSA-65 Pulsar-65 threshold signature",
				ChainTipHashHex:   hex.EncodeToString(genesisParent[:]),
				Block:             qblockToVec(b1),
				WireHex:           hex.EncodeToString(wire1),
				TranscriptHashHex: hex.EncodeToString(th1[:]),
				QBlockHashHex:     hex.EncodeToString(hash1[:]),
				Accept:            true,
			},
			{
				Name:              "valid_chained_height2_pulsar65",
				Description:       "Canonical LP-4015 height-2 Q-Block chaining parent_qblock_hash to height-1 QBlockHash",
				ChainTipHashHex:   hex.EncodeToString(hash1[:]),
				Block:             qblockToVec(b2),
				WireHex:           hex.EncodeToString(wire2),
				TranscriptHashHex: hex.EncodeToString(th2[:]),
				QBlockHashHex:     hex.EncodeToString(hash2[:]),
				Accept:            true,
			},
			{
				Name:              "reject_tampered_signature",
				Description:       "Single bit flipped in Pulsar-65 threshold signature MUST fail unmodified FIPS 204 ML-DSA-65 verification",
				ChainTipHashHex:   hex.EncodeToString(genesisParent[:]),
				Block:             qblockToVec(&bTamperedSig),
				WireHex:           hex.EncodeToString(wireTamperedSig),
				TranscriptHashHex: hex.EncodeToString(thTamperedSig[:]),
				QBlockHashHex:     hex.EncodeToString(hashTamperedSig[:]),
				Accept:            false,
				ExpectedError:     "pulsar_signature_invalid",
			},
			{
				Name:              "reject_tampered_root",
				Description:       "Tail byte flipped in state_root with original signature MUST change TranscriptHash and fail verification",
				ChainTipHashHex:   hex.EncodeToString(genesisParent[:]),
				Block:             qblockToVec(&bTamperedRoot),
				WireHex:           hex.EncodeToString(wireTamperedRoot),
				TranscriptHashHex: hex.EncodeToString(thTamperedRoot[:]),
				QBlockHashHex:     hex.EncodeToString(hashTamperedRoot[:]),
				Accept:            false,
				ExpectedError:     "pulsar_signature_invalid",
			},
			{
				Name:              "reject_wrong_epoch_commitment",
				Description:       "Q-Block with mismatched zchain_state_root MUST be rejected before signature verification even if validly signed",
				ChainTipHashHex:   hex.EncodeToString(genesisParent[:]),
				Block:             qblockToVec(&bWrongEpoch),
				WireHex:           hex.EncodeToString(wireWrongEpoch),
				TranscriptHashHex: hex.EncodeToString(thWrongEpoch[:]),
				QBlockHashHex:     hex.EncodeToString(hashWrongEpoch[:]),
				Accept:            false,
				ExpectedError:     "epoch_commitment_mismatch",
			},
			{
				Name:              "reject_forbidden_proof_system",
				Description:       "Q-Block carrying forbidden classical proof policy 0x80 (Groth16BN254Forbid) MUST be refused before signature verification",
				ChainTipHashHex:   hex.EncodeToString(genesisParent[:]),
				Block:             qblockToVec(&bForbiddenProof),
				WireHex:           hex.EncodeToString(wireForbiddenProof),
				TranscriptHashHex: hex.EncodeToString(thForbiddenProof[:]),
				QBlockHashHex:     hex.EncodeToString(hashForbiddenProof[:]),
				Accept:            false,
				ExpectedError:     "forbidden_proof_system",
			},
			{
				Name:          "reject_individual_validator_signatures_json",
				Description:   "LP-4015 prohibits individual validator signature arrays inside Q-Blocks; JSON payload with validator_signatures MUST be rejected",
				RawJSON:       forbiddenJSON,
				Accept:        false,
				ExpectedError: "individual_validator_signatures_forbidden",
			},
			{
				Name:            "reject_trailing_validator_signatures_wire",
				Description:     "LP-4015 wire format has no field for per-validator signatures; trailing bytes after the single Pulsar-65 signature MUST be rejected",
				ChainTipHashHex: hex.EncodeToString(genesisParent[:]),
				WireHex:         hex.EncodeToString(wireWithTrailing),
				Accept:          false,
				ExpectedError:   "trailing_bytes_or_individual_signatures",
			},
		},
	}
}

// MarshalQBlockLP4015Vectors serializes v deterministically with trailing newline.
func MarshalQBlockLP4015Vectors(v QBlockLP4015Vectors) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
