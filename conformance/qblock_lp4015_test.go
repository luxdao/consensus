// Copyright (C) 2025-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package conformance

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"lux.network/consensus/config"
	"lux.network/consensus/protocol/quasar"
)

const qblockLP4015GoldenPath = "qblock_lp4015_vectors.json"

type alwaysMeetsThreshold struct{}

func (alwaysMeetsThreshold) BitmapMeetsThreshold(bitmap [48]byte, _ [48]byte) bool {
	var zero [48]byte
	return bitmap != zero
}

func mustDecodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("decode 32-byte hex %q: len=%d err=%v", s, len(b), err)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

func mustDecodeHex48(t *testing.T, s string) [48]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 48 {
		t.Fatalf("decode 48-byte hex %q: len=%d err=%v", s, len(b), err)
	}
	var out [48]byte
	copy(out[:], b)
	return out
}

func TestQBlockLP4015VectorsMatchGolden(t *testing.T) {
	got, err := MarshalQBlockLP4015Vectors(BuildQBlockLP4015Vectors())
	if err != nil {
		t.Fatalf("MarshalQBlockLP4015Vectors: %v", err)
	}
	if *update {
		if err := os.WriteFile(qblockLP4015GoldenPath, got, 0o644); err != nil {
			t.Fatalf("write %s: %v", qblockLP4015GoldenPath, err)
		}
		t.Logf("wrote %s (%d bytes)", qblockLP4015GoldenPath, len(got))
		return
	}
	want, err := os.ReadFile(qblockLP4015GoldenPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with -update to generate)", qblockLP4015GoldenPath, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s drifted from BuildQBlockLP4015Vectors(); run with -update if intentional", qblockLP4015GoldenPath)
	}
}

func TestQBlockLP4015VectorsVerifyInGo(t *testing.T) {
	raw, err := os.ReadFile(qblockLP4015GoldenPath)
	if err != nil {
		t.Fatalf("read %s: %v", qblockLP4015GoldenPath, err)
	}
	var vecs QBlockLP4015Vectors
	if err := json.Unmarshal(raw, &vecs); err != nil {
		t.Fatalf("unmarshal %s: %v", qblockLP4015GoldenPath, err)
	}

	// Pin canonical domain tags outright.
	if vecs.Standard != "LP-4015" {
		t.Fatalf("standard=%q, want LP-4015", vecs.Standard)
	}
	if vecs.Customization != "QUASAR-Q-BLOCK-V1" {
		t.Fatalf("customization=%q, want QUASAR-Q-BLOCK-V1", vecs.Customization)
	}
	if vecs.ProtocolTag != "Q-Chain" {
		t.Fatalf("protocol_tag=%q, want Q-Chain", vecs.ProtocolTag)
	}
	if vecs.EpochCommitmentDomain != "QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1" {
		t.Fatalf("epoch_commitment_domain=%q, want QUASAR-ZCHAIN-EPOCH-COMMITMENT-V1", vecs.EpochCommitmentDomain)
	}

	pkBytes, err := hex.DecodeString(vecs.GroupPublicKeyHex)
	if err != nil {
		t.Fatalf("decode group_public_key_hex: %v", err)
	}
	verifier := quasar.NewPulsar65MLDSAVerifier()
	pkHash, err := verifier.RegisterGroupPublicKey(pkBytes)
	if err != nil {
		t.Fatalf("RegisterGroupPublicKey: %v", err)
	}
	wantPKHash := mustDecodeHex48(t, vecs.GroupPublicKeyHashHex)
	if pkHash != wantPKHash {
		t.Fatalf("group_public_key_hash mismatch: got %x want %x", pkHash, wantPKHash)
	}

	epoch := quasar.EpochCommitment{
		ZChainStateRoot:    mustDecodeHex48(t, vecs.EpochCommitment.ZChainStateRootHex),
		ValidatorSetRoot:   mustDecodeHex48(t, vecs.EpochCommitment.ValidatorSetRootHex),
		CommitteeRoot:      mustDecodeHex48(t, vecs.EpochCommitment.CommitteeRootHex),
		DKGTranscriptRoot:  mustDecodeHex48(t, vecs.EpochCommitment.DKGTranscriptRootHex),
		GroupPublicKeyHash: mustDecodeHex48(t, vecs.EpochCommitment.GroupPublicKeyHashHex),
	}
	wantEpochRoot := mustDecodeHex48(t, vecs.EpochCommitment.CommitmentRootHex)
	if gotRoot := epoch.CommitmentRoot(); gotRoot != wantEpochRoot {
		t.Fatalf("epoch commitment root mismatch: got %x want %x", gotRoot, wantEpochRoot)
	}

	for _, tc := range vecs.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			if len(tc.RawJSON) > 0 {
				err := quasar.RejectForbiddenQBlockJSONFields(tc.RawJSON)
				if tc.Accept {
					if err != nil {
						t.Fatalf("unexpected JSON rejection: %v", err)
					}
					return
				}
				if !errors.Is(err, quasar.ErrQBlockIndividualSignaturesForbidden) {
					t.Fatalf("got err=%v, want ErrQBlockIndividualSignaturesForbidden", err)
				}
				return
			}

			wireBytes, err := hex.DecodeString(tc.WireHex)
			if err != nil {
				t.Fatalf("decode wire_hex: %v", err)
			}
			blk, unmarshalErr := quasar.UnmarshalQBlock(wireBytes)
			if tc.ExpectedError == "trailing_bytes_or_individual_signatures" {
				if unmarshalErr == nil {
					t.Fatalf("expected UnmarshalQBlock to reject trailing bytes, but it succeeded")
				}
				return
			}
			if unmarshalErr != nil {
				t.Fatalf("UnmarshalQBlock: %v", unmarshalErr)
			}

			// Verify wire re-encoding matches byte-for-byte.
			reEncoded, err := blk.Marshal()
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			if !bytes.Equal(reEncoded, wireBytes) {
				t.Fatalf("re-encoded wire bytes differ from vector")
			}

			// Verify canonical TranscriptHash and QBlockHash match vector.
			gotTH := blk.TranscriptHash()
			wantTH := mustDecodeHex32(t, tc.TranscriptHashHex)
			if gotTH != wantTH {
				t.Fatalf("TranscriptHash mismatch: got %x want %x", gotTH, wantTH)
			}
			gotHash, err := blk.Hash()
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			wantHash := mustDecodeHex32(t, tc.QBlockHashHex)
			if gotHash != wantHash {
				t.Fatalf("QBlockHash mismatch: got %x want %x", gotHash, wantHash)
			}

			ctx := quasar.AcceptanceContext{
				Profile: quasar.SecurityProfile{
					ProfileID:        uint32(config.ProfileStrictPQ),
					HashSuiteID:      config.HashSuiteSHA3NIST,
					FinalitySchemeID: config.SigSchemePulsar65,
					ProofPolicyID:    config.ProofPolicySTARKFRISHA3PQ,
					ProofBackendID:   config.ProofBackendP3QSTARKFRISHA3,
				},
				EpochCommitment:   epoch,
				ChainTipHash:      mustDecodeHex32(t, tc.ChainTipHashHex),
				NetworkPolicy:     quasar.NetworkPolicyStrictPQ,
				ThresholdVerifier: alwaysMeetsThreshold{},
				Verifier:          verifier,
			}

			acceptErr := quasar.AcceptQBlock(blk, ctx)
			if tc.Accept {
				if acceptErr != nil {
					t.Fatalf("expected AcceptQBlock to succeed, got %v", acceptErr)
				}
				return
			}
			if acceptErr == nil {
				t.Fatalf("expected AcceptQBlock to fail with %s, got nil", tc.ExpectedError)
			}
			switch tc.ExpectedError {
			case "pulsar_signature_invalid":
				if !errors.Is(acceptErr, quasar.ErrQBlockPulsarMVerifyFail) {
					t.Fatalf("got %v, want ErrQBlockPulsarMVerifyFail", acceptErr)
				}
			case "epoch_commitment_mismatch":
				if !errors.Is(acceptErr, quasar.ErrQBlockZChainStateRootMismatch) {
					t.Fatalf("got %v, want ErrQBlockZChainStateRootMismatch", acceptErr)
				}
			case "forbidden_proof_system":
				if !errors.Is(acceptErr, quasar.ErrQBlockProofPolicyMismatch) &&
					!errors.Is(acceptErr, quasar.ErrQBlockForbiddenProofSystem) {
					t.Fatalf("got %v, want ErrQBlockProofPolicyMismatch or ErrQBlockForbiddenProofSystem", acceptErr)
				}
			default:
				t.Fatalf("unhandled expected_error %q (got %v)", tc.ExpectedError, acceptErr)
			}
		})
	}
}
