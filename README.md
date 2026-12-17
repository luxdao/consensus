<p align="center"><img src=".github/hero.svg" alt="consensus" width="880"></p>

# Lux Consensus

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/luxfi/consensus&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/luxfi/consensus&ref=main&action=edit)

> Lux is not merely adding post-quantum signatures to a chain; it defines a hybrid finality architecture for DAG-native consensus, with protocol-agnostic threshold lifecycle, post-quantum threshold sealing, and cross-chain propagation of Horizon finality.

See [LP-105 §Claims and evidence](https://github.com/luxfi/lps/blob/main/LP-105-lux-stack-lexicon.md#claims-and-evidence) for the canonical claims/evidence table and the ten architectural commitments — single source of truth.

[![CI Status](https://github.com/luxfi/consensus/actions/workflows/ci.yml/badge.svg)](https://github.com/luxfi/consensus/actions)
[![Go Version](https://img.shields.io/badge/go-1.26-blue)](https://go.dev)

## What decides finality

`engine/chain` is the engine `luxd` builds — `chains/manager.go` calls
`consensuschain.NewRuntime` and injects a BLS `VoteVerifier`. It decides by
metastable sampling to β-confidence and records the decision on the ladder in
[`engine/chain/finality.go`](engine/chain/finality.go):

    Photon → Wave → Nova → Quasar → Horizon

Nova is a strict majority of stake and authorizes LOCAL execution; it is
reorgable. Quasar is a strict two-thirds of stake and is the export rung —
bridges, DEX settlement, cross-chain, validator-set transitions. Both floors have
one definition, `config.TwoThirdsStakeFloor` and `config.HalfStakeFloor`, which
the certificate verifier enforces and the parameter sizer derives α from, so the
count threshold cannot drift from the stake predicate.

The certificate ([`engine/chain/cert.go`](engine/chain/cert.go)) is the portable
witness of a decision, not a second decider: α distinct validators each sign
ACCEPT over one position, nothing is aggregated, and any node holding the votes
assembles byte-identical bytes.

**The standard is written down.** The signed message, the certificate wire form,
both stake floors, the ladder's authorizations and the committee parameters are
emitted from those definitions into
[`conformance/corpus.json`](conformance/corpus.json). An implementation in
another language is conformant when it reproduces that file exactly. Regenerate
with `go test ./conformance -update`; a diff there is a protocol change.

Of the packages below, `engine/chain` uses `protocol/quasar` and no other.

## Quasar Family of Consensus

Quasar is the consensus engine for the Lux network. It provides unified
consensus for linear chains (P-Chain, C-Chain) and DAG chains (X-Chain) with
post-quantum finality via three independent cryptographic signing paths.

### November 2026 Module-LWE assessment

The November 30 research does not establish a practical break of Quasar finality.
Hybrid checkpoint policy permits Pulsar or its ML-DSA rollup alternative.
Strict Quasar requires Beam, Pulsar and Corona. The two lattice signatures
share a hardness family. Standalone FIPS 205 SLH-DSA is hash-based and outside
this result, but Magnetar's threshold/proof track is unfinished. This
assessment covers source policies; active mainnet policy requires deployment
verification. The abstract epoch-policy model is not Magnetar implementation
or production-readiness evidence, and no Polaris Max upgrade is recommended.

[Policy definitions](protocol/quasar/cert_policy_table.go) · [Anthropic Paper 1](https://github.com/anthropics/formal-math/blob/487d55985d80f85f6b749248c513ec43eae38336/lattices/papers/01-quasi-polynomial-quantum-algorithms.pdf) · [CIRG assessment](https://cirg.org/statements/1/)

### Sub-Protocols

| Protocol | Role | Package |
|----------|------|---------|
| **Photon** | K-of-N committee selection via Fisher-Yates sampling with luminance-weighted reputation | `protocol/photon` |
| **Wave** | Per-round threshold voting with FPC (Fast Probabilistic Consensus) | `protocol/wave` |
| **Focus** | Confidence accumulation: beta consecutive successes = local finality | `protocol/focus` |
| **Nova** | Linear chain consensus mode (P-Chain, C-Chain) -- wraps Ray | `protocol/nova` |
| **Nebula** | DAG consensus mode (X-Chain) -- wraps Field | `protocol/nebula` |
| **Prism** | DAG geometry: frontiers, cuts, uniform peer sampling | `protocol/prism` |
| **Horizon** | DAG order-theory: reachability, LCA, transitive closure, skip lists | `protocol/horizon` |
| **Flare** | DAG certificate/skip detection via 2f+1 quorum | `protocol/flare` |
| **Ray** | Linear chain finality driver: Wave + Focus + Sink | `protocol/ray` |
| **Field** | DAG finality driver: Wave + safe-prefix commit | `protocol/field` |
| **Quasar** | BLS + Pulsar + ML-DSA threshold signing, epoch management | `protocol/quasar` |

### Signing Modes

Each cryptographic layer is independently toggleable:

| Mode | Layers | Use Case |
|------|--------|----------|
| BLS-only | BLS12-381 threshold | Fastest classical consensus |
| BLS + ML-DSA | BLS + FIPS 204 ML-DSA-65 | Dual with PQ identity proof |
| BLS + Pulsar | BLS + Ring-LWE 2-round threshold | Dual with PQ threshold proof |
| BLS + Pulsar + ML-DSA | All three in parallel | Full Quasar (triple mode) |

`IsTripleMode()` returns true when all three paths are configured.
`TripleSignRound1` runs BLS + Pulsar + ML-DSA signing in parallel goroutines.

### PQ Mode Selection (Configurable)

The active mode is selectable at runtime via `config.PQMode` or the
`CONSENSUS_PQ_MODE` env var. Defined in `config/pq_mode.go`:

| Mode | Env value | Maps to wire policy |
|------|-----------|---------------------|
| `BLSOnly` | `bls` | `PolicyQuorum` |
| `BLSPlusMLDSA` | `bls-mldsa` | `PolicyPQ` |
| `BLSPlusCorona` | `bls-rt` | `PolicyPZ` |
| `BLSPlusGroth16` | `bls-z` | `PolicyQuantum` (placeholder) |
| `TripleQuantum` | `triple` | `PolicyQuantum` |

Run `bench/pq_modes_bench_test.go` for measured per-mode signing /
aggregation / verify costs and cert sizes. Storage and cert size
trade-offs:

| Mode | Sign | Agg | Verify | Cert | Storage 10K |
|------|------|-----|--------|------|-------------|
| bls | 312 µs | 8.6 ms | 714 µs | 123 B | 1.17 MB |
| bls-mldsa | 369 µs | 8.5 ms | 3.4 ms | 69 KB | 665 MB |
| bls-rt | 39 ms | 3.3 s | 1.6 ms | 33 KB | 318 MB |
| triple | 40 ms | 3.3 s | 4.3 ms | 102 KB | 981 MB |

Pulsar / triple include the full 2-round Pulsar threshold protocol
(`github.com/luxfi/pulsar/threshold` — Pulsar is Lux's variant with
DKG2 and Pulsar-SHA3 hash suite). Production parameters M=8, N=7,
LogN=8 (ring degree 256), Q=2^48-ish: classical 2^142, quantum 2^130.
Cert-size floor of ~33 KB is set by the (C, Z, Delta) ring polynomials;
`protocol/quasar/cert_size_compare_test.go` measures and verifies this.

## Architecture

```
consensus/
  protocol/
    photon/       Committee selection (Emitter + Luminance)
    wave/         Threshold voting + FPC
      fpc/        Fast Probabilistic Consensus selector
    focus/        Confidence counter (beta tracker)
    prism/        DAG cuts, frontiers, uniform sampling
    horizon/      DAG reachability, LCA, skip lists
    flare/        DAG cert/skip classification (2f+1)
    ray/          Linear chain driver (Nova uses this)
    field/        DAG finality driver (Nebula uses this)
    nova/         Linear chain consensus mode
    nebula/       DAG consensus mode
    chain/        Block interface primitives
    quasar/       BLS + Pulsar + ML-DSA threshold signing
  engine/         Consensus engine (Chain, DAG, PQ wrappers)
  core/           Core types, DAG structures
  types/          Block, Vote, Config, Bag
  config/         Parameter presets (single, local, testnet, mainnet)
  runtime/        VM wiring (chain IDs, validators, logging)
  pkg/wire/       Wire protocol credentials (ML-DSA-44/65/87 + BLS + Ed25519)
  bench/          Benchmarks
  version/        Re-exports github.com/luxfi/version
```

## Consensus Flow

### Linear Chains (Nova)

```
Photon (select committee) -> Wave (threshold vote) -> Focus (count beta) -> Ray (decide) -> Sink
```

### DAG Chains (Nebula)

```
Photon (select committee) -> Wave (threshold vote per frontier vertex)
  -> Flare (cert/skip) -> Horizon (safe prefix) -> Field (commit ordered prefix) -> Committer
```

### Quasar PQ Finality

After consensus decision, the Quasar signing layer produces threshold certificates:

1. BLS: single-round threshold share via `crypto/threshold`
2. Pulsar: 2-round Ring-LWE threshold via `luxfi/corona/threshold`
3. ML-DSA-65: single-round FIPS 204 identity signature

All three run in parallel. A block is quantum-final when all configured certificate
layers are valid.

## Key Hierarchy

| Layer | Key Type | Purpose |
|-------|----------|---------|
| Node-ID | Ed25519 | P2P transport auth |
| Validator-BLS | BLS12-381 | Classical finality votes |
| Validator-PQ | Pulsar (Ring-LWE) | PQ finality shares |
| Validator-ID | ML-DSA-65 (FIPS 204) | PQ identity attestation |
| Wallet (EVM) | secp256k1 | User transaction signatures |
| Wallet (X-Chain) | secp256k1 | UTXO locking |

## Quick Start

```go
import "github.com/luxfi/consensus"

chain := consensus.NewChain(consensus.DefaultConfig())

ctx := context.Background()
if err := chain.Start(ctx); err != nil {
    log.Fatal(err)
}
defer chain.Stop()

block := &consensus.Block{
    ID:       consensus.NewID(),
    ParentID: consensus.GenesisID,
    Height:   1,
    Payload:  []byte("Hello, Lux!"),
}
if err := chain.Add(ctx, block); err != nil {
    log.Fatal(err)
}
```

## Configuration

```go
// Auto-configure based on validator count
params := consensus.GetConfig(21) // mainnet defaults

// Or use presets
consensus.SingleValidatorParams() // 1 node, dev
consensus.LocalParams()           // 5 nodes, local
consensus.TestnetParams()         // 11 nodes, testnet
consensus.MainnetParams()         // 21 nodes, production
```

## Benchmarks

Measured on Apple M1 Max:

| Component | Operation | Time/Op |
|-----------|-----------|---------|
| Wave | Vote round | 3.38 us |
| Photon | K-of-N selection | 3.03 us |
| Luminance | Brightness update | 72 ns |

ZAP wire protocol (measured, `bench/`):

| Configuration | Throughput |
|--------------|------------|
| Single connection | 114K TPS |
| 20 parallel connections | 376K TPS |
| 50 conns + batch 1000 | 20.26M TPS |

## Testing

```bash
GOWORK=off go test ./...
GOWORK=off go test -bench=. ./bench/
```

## Security Model

1. **Pre-quantum**: Attacker must corrupt >= 1/3 stake to fork
2. **Q-day (BLS broken)**: Lattice certificates prevent unsafe finalization
3. **Post-quantum**: Security rests on Module-LWE (Pulsar) + Module-LWE/SIS (ML-DSA)

## License

Licensed under either of the [Apache License 2.0](LICENSE-APACHE) or the [MIT License](LICENSE-MIT), at your option (`Apache-2.0 OR MIT`).
