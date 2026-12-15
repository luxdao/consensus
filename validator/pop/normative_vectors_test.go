// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package pop

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/luxfi/crypto/bls"
	"github.com/luxfi/crypto/mldsa"
	"github.com/luxfi/crypto/mlkem"
	"github.com/luxfi/ids"
)

type normativeVectors struct {
	Version    string `json:"version"`
	NodeIDV1   struct {
		Domain string `json:"domain"`
		Cases  []struct {
			Name      string `json:"name"`
			ChainID   string `json:"chain_id"`
			Scheme    uint8  `json:"scheme"`
			PublicKey string `json:"public_key"`
			NodeID    string `json:"node_id"`
		} `json:"cases"`
	} `json:"node_id_v1"`
	LP10603Pop struct {
		DST                 string `json:"dst"`
		ChainIDHanzoMainnet string `json:"chain_id_hanzo_mainnet"`
		ChainIDHanzoTestnet string `json:"chain_id_hanzo_testnet"`
		Cases               []struct {
			Name     string `json:"name"`
			Version  string `json:"version"`
			ChainID  string `json:"chain_id"`
			NodeID   string `json:"node_id"`
			PubKey   string `json:"pubkey"`
			Message  string `json:"message"`
			Proof    string `json:"proof"`
			Accepted bool   `json:"accepted"`
			Error    string `json:"error"`
		} `json:"cases"`
	} `json:"lp10603_pop"`
	MLDSA65Ctx struct {
		PublicKey string `json:"public_key"`
		SecretKey string `json:"secret_key"`
		Cases     []struct {
			Name   string `json:"name"`
			Ctx    string `json:"ctx"`
			MsgHex string `json:"msg_hex"`
			SigHex string `json:"sig_hex"`
		} `json:"cases"`
	} `json:"mldsa65_ctx_det"`
	MLKEM768 struct {
		PublicKey    string `json:"public_key"`
		SecretKey    string `json:"secret_key"`
		Ciphertext   string `json:"ciphertext"`
		SharedSecret string `json:"shared_secret"`
	} `json:"mlkem768"`
}

func decodeHexVec(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	return b
}

func TestNormativeCryptoVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/normative_crypto_vectors.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vec normativeVectors
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}

	// 1. NodeID V1
	t.Run("node_id_v1", func(t *testing.T) {
		if vec.NodeIDV1.Domain != "NODE_ID_V1" {
			t.Fatalf("domain = %q, want NODE_ID_V1", vec.NodeIDV1.Domain)
		}
		for _, tc := range vec.NodeIDV1.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				var chain ids.ID
				copy(chain[:], decodeHexVec(t, tc.ChainID))
				pk := decodeHexVec(t, tc.PublicKey)
				want := decodeHexVec(t, tc.NodeID)
				got, _, err := ids.NodeIDScheme(tc.Scheme).DeriveMLDSA(chain, pk)
				if err != nil {
					t.Fatalf("DeriveMLDSA: %v", err)
				}
				if !bytes.Equal(got[:], want) {
					t.Fatalf("node_id mismatch: got %x want %x", got[:], want)
				}
			})
		}
	})

	// 2. LP-10603 chain-scoped PoP + V1 node-bound PoP
	t.Run("lp10603_pop", func(t *testing.T) {
		if vec.LP10603Pop.DST != DST {
			t.Fatalf("DST = %q, want %q", vec.LP10603Pop.DST, DST)
		}
		for _, tc := range vec.LP10603Pop.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				var chain ids.ID
				copy(chain[:], decodeHexVec(t, tc.ChainID))
				var n ids.NodeID
				copy(n[:], decodeHexVec(t, tc.NodeID))
				pk := decodeHexVec(t, tc.PubKey)
				proof := decodeHexVec(t, tc.Proof)

				var verifyErr error
				switch tc.Version {
				case "v2_lp10603":
					if tc.Message != "" {
						msg, err := ChainMessage(chain, n, pk)
						if err != nil {
							t.Fatalf("ChainMessage: %v", err)
						}
						if !bytes.Equal(msg, decodeHexVec(t, tc.Message)) {
							t.Fatalf("ChainMessage mismatch")
						}
					}
					verifyErr = VerifyChain(chain, n, pk, proof)
				case "v1_node_bound":
					if tc.Message != "" {
						msg, err := Message(n, pk)
						if err != nil {
							t.Fatalf("Message: %v", err)
						}
						if !bytes.Equal(msg, decodeHexVec(t, tc.Message)) {
							t.Fatalf("Message mismatch")
						}
					}
					verifyErr = Verify(n, pk, proof)
				default:
					t.Fatalf("unknown version %q", tc.Version)
				}

				if tc.Accepted {
					if verifyErr != nil {
						t.Fatalf("expected accept, got error: %v", verifyErr)
					}
				} else {
					if verifyErr == nil {
						t.Fatalf("expected error (%s), got nil", tc.Error)
					}
					switch tc.Error {
					case "possession":
						if !errors.Is(verifyErr, ErrPossession) {
							t.Fatalf("got %v, want ErrPossession", verifyErr)
						}
					case "key":
						if !errors.Is(verifyErr, ErrKey) {
							t.Fatalf("got %v, want ErrKey", verifyErr)
						}
					case "proof":
						if !errors.Is(verifyErr, ErrProof) {
							t.Fatalf("got %v, want ErrProof", verifyErr)
						}
					}
				}
			})
		}
	})

	// 3. ML-DSA-65 deterministic context-string signatures
	t.Run("mldsa65_ctx_det", func(t *testing.T) {
		pk, err := mldsa.PublicKeyFromBytes(decodeHexVec(t, vec.MLDSA65Ctx.PublicKey), mldsa.MLDSA65)
		if err != nil {
			t.Fatalf("PublicKeyFromBytes: %v", err)
		}
		sk, err := mldsa.PrivateKeyFromBytes(mldsa.MLDSA65, decodeHexVec(t, vec.MLDSA65Ctx.SecretKey))
		if err != nil {
			t.Fatalf("PrivateKeyFromBytes: %v", err)
		}
		for _, tc := range vec.MLDSA65Ctx.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				msg := decodeHexVec(t, tc.MsgHex)
				wantSig := decodeHexVec(t, tc.SigHex)
				ctx := []byte(tc.Ctx)
				gotSig, err := sk.SignCtxDeterministic(msg, ctx)
				if err != nil {
					t.Fatalf("SignCtxDeterministic: %v", err)
				}
				if !bytes.Equal(gotSig, wantSig) {
					t.Fatalf("ML-DSA-65 det sig mismatch for %s", tc.Name)
				}
				if !pk.VerifySignatureCtx(msg, gotSig, ctx) {
					t.Fatalf("VerifySignatureCtx rejected valid signature")
				}
				if pk.VerifySignatureCtx(msg, gotSig, append(append([]byte{}, ctx...), "/wrong"...)) {
					t.Fatalf("VerifySignatureCtx accepted wrong context")
				}
			})
		}
	})

	// 4. ML-KEM-768 decapsulation vector
	t.Run("mlkem768", func(t *testing.T) {
		sk, err := mlkem.PrivateKeyFromBytes(decodeHexVec(t, vec.MLKEM768.SecretKey), mlkem.MLKEM768)
		if err != nil {
			t.Fatalf("PrivateKeyFromBytes: %v", err)
		}
		ct := decodeHexVec(t, vec.MLKEM768.Ciphertext)
		wantSS := decodeHexVec(t, vec.MLKEM768.SharedSecret)
		gotSS, err := sk.Decapsulate(ct)
		if err != nil {
			t.Fatalf("Decapsulate: %v", err)
		}
		if !bytes.Equal(gotSS, wantSS) {
			t.Fatalf("ML-KEM-768 shared secret mismatch")
		}
	})
}

func TestSignChainRoundTripAndCrossChainRefusal(t *testing.T) {
	sk := key(t, 0x05)
	n := node(0x33)
	var chainA, chainB ids.ID
	chainA[0] = 0xAA
	chainB[0] = 0xBB

	pk := bls.PublicKeyToCompressedBytes(sk.PublicKey())
	proofA, err := SignChain(sk, chainA, n)
	if err != nil {
		t.Fatalf("SignChain: %v", err)
	}
	if err := VerifyChain(chainA, n, pk, proofA); err != nil {
		t.Fatalf("VerifyChain on chainA: %v", err)
	}
	if err := VerifyChain(chainB, n, pk, proofA); !errors.Is(err, ErrPossession) {
		t.Fatalf("cross-chain replay: got %v, want ErrPossession", err)
	}
	if err := Verify(n, pk, proofA); !errors.Is(err, ErrPossession) {
		t.Fatalf("chain-scoped proof under v1 Verify: got %v, want ErrPossession", err)
	}
}
