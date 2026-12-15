// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// vote_binding.go — explicit, upgrade-gated VoteBinding policy for
// VotePosition.ExecutionStateRoot across Go, Rust, and C++ runtimes.
//
// Existing Go/proposervm mainnets sign Transport bindings
// (ExecutionStateRoot == ids.Empty). Executed binding populates
// ExecutionStateRoot with the VM's post-execution state root so divergent
// execution cannot form a quorum.
//
// Changing binding mode on a live network changes CanonicalVoteMessage and is
// therefore NEVER implicit: zero-value VoteBindingPolicy is Transport at all
// heights, and Executed binding activates only when explicitly configured or
// at/after an explicit ExecutedAtHeight upgrade height.
package chain

import (
	"errors"
	"fmt"
	"strings"

	"github.com/luxfi/ids"
)

// ErrUnknownVoteBinding is returned when parsing an unrecognized VoteBinding name.
var ErrUnknownVoteBinding = errors.New("chain: unknown vote binding mode (expected \"transport\" or \"executed\")")

// VoteBinding selects whether VotePosition.ExecutionStateRoot is zeroed
// (Transport) or bound to the VM's post-execution state root (Executed).
type VoteBinding uint8

const (
	// VoteBindingTransport leaves ExecutionStateRoot as ids.Empty ([0;32]).
	// Default for existing Go/proposervm networks so vote preimages remain
	// byte-identical unless explicitly upgraded.
	VoteBindingTransport VoteBinding = iota
	// VoteBindingExecuted binds ExecutionStateRoot to the VM's post-execution
	// state root. Validators with divergent execution compute different vote
	// preimages and cannot co-certify.
	VoteBindingExecuted
)

// String returns the canonical lowercase wire/config name.
func (b VoteBinding) String() string {
	switch b {
	case VoteBindingTransport:
		return "transport"
	case VoteBindingExecuted:
		return "executed"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(b))
	}
}

// ParseVoteBinding parses a canonical vote binding name ("transport" or "executed").
// An empty string resolves to VoteBindingTransport (the backward-safe default).
func ParseVoteBinding(s string) (VoteBinding, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "transport":
		return VoteBindingTransport, nil
	case "executed":
		return VoteBindingExecuted, nil
	default:
		return VoteBindingTransport, fmt.Errorf("%w: %q", ErrUnknownVoteBinding, s)
	}
}

// VoteBindingPolicy determines the effective VoteBinding at each block height.
// The zero value is Transport at all heights (backward-compatible with all
// existing Go/proposervm networks).
type VoteBindingPolicy struct {
	// Mode is the base binding mode when ExecutedAtHeight is nil or not yet reached.
	Mode VoteBinding
	// ExecutedAtHeight, when non-nil, activates VoteBindingExecuted for every
	// block with height >= *ExecutedAtHeight while keeping heights below it on Mode.
	ExecutedAtHeight *uint64
}

// TransportPolicy returns a policy that uses Transport binding at all heights.
func TransportPolicy() VoteBindingPolicy {
	return VoteBindingPolicy{Mode: VoteBindingTransport}
}

// ExecutedPolicy returns a policy that uses Executed binding at all heights.
func ExecutedPolicy() VoteBindingPolicy {
	return VoteBindingPolicy{Mode: VoteBindingExecuted}
}

// UpgradeGatedPolicy returns a policy that uses Transport binding below
// activationHeight and Executed binding at height >= activationHeight.
func UpgradeGatedPolicy(activationHeight uint64) VoteBindingPolicy {
	h := activationHeight
	return VoteBindingPolicy{
		Mode:             VoteBindingTransport,
		ExecutedAtHeight: &h,
	}
}

// Effective returns the active VoteBinding for the given block height.
func (p VoteBindingPolicy) Effective(height uint64) VoteBinding {
	if p.Mode == VoteBindingExecuted {
		return VoteBindingExecuted
	}
	if p.ExecutedAtHeight != nil && height >= *p.ExecutedAtHeight {
		return VoteBindingExecuted
	}
	return VoteBindingTransport
}

// EffectiveStateRoot returns executedRoot when Executed binding is active at
// height, and ids.Empty when Transport binding is active.
func (p VoteBindingPolicy) EffectiveStateRoot(height uint64, executedRoot ids.ID) ids.ID {
	if p.Effective(height) == VoteBindingExecuted {
		return executedRoot
	}
	return ids.Empty
}

// NormalizePosition returns a copy of pos with ExecutionStateRoot normalized
// according to the policy at pos.Height.
func (p VoteBindingPolicy) NormalizePosition(pos VotePosition) VotePosition {
	pos.ExecutionStateRoot = p.EffectiveStateRoot(pos.Height, pos.ExecutionStateRoot)
	return pos
}

// WithVoteBinding sets the explicit VoteBindingPolicy for the engine.
// When omitted, the engine uses the zero-value policy (Transport at all heights).
func WithVoteBinding(policy VoteBindingPolicy) Option {
	return func(t *Transitive) {
		t.voteBinding = policy
	}
}

// VoteBindingPolicy returns the engine's configured vote binding policy.
func (t *Transitive) VoteBindingPolicy() VoteBindingPolicy {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.voteBinding
}
