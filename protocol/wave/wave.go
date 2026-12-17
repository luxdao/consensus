package wave

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"lux.network/consensus/core/types"
	"lux.network/consensus/protocol/prism"
	"lux.network/consensus/protocol/wave/fpc"
)

// Photon represents a vote message in the consensus protocol
type Photon[T comparable] struct {
	Item      T
	Prefer    bool
	Sender    types.NodeID
	Timestamp time.Time
}

// Transport handles network communication for voting
type Transport[T comparable] interface {
	RequestVotes(ctx context.Context, peers []types.NodeID, item T) <-chan Photon[T]
	MakeLocalPhoton(item T, prefer bool) Photon[T]
}

// Config holds configuration for wave consensus
type Config struct {
	K         int           // Sample size
	Alpha     float64       // Threshold ratio (used when FPC disabled)
	Beta      uint32        // Confidence threshold
	RoundTO   time.Duration // Round timeout
	EnableFPC bool          // Enable Fast Probabilistic Consensus
	ThetaMin  float64       // FPC minimum threshold (default: 0.5)
	ThetaMax  float64       // FPC maximum threshold (default: 0.8)
	FPCSeed   []byte        // FPC seed (required when EnableFPC=true); use fpc.DeriveEpochSeed
}

// WaveState represents the polling state of an item in wave consensus
type WaveState struct {
	Decided bool
	Result  types.Decision
	Count   uint32
}

// Wave manages threshold voting and confidence building
type Wave[T comparable] struct {
	cfg Config
	cut prism.Cut[T]
	tx  Transport[T]

	// FPC support
	fpcSelector *fpc.Selector
	phase       uint64 // Current phase for FPC threshold selection

	// State tracking
	mu     sync.RWMutex
	states map[T]*WaveState
	prefs  map[T]bool // current preferences
}

// New creates a new Wave instance.
// When cfg.EnableFPC is true, cfg.FPCSeed must be non-empty.
func New[T comparable](cfg Config, cut prism.Cut[T], tx Transport[T]) (Wave[T], error) {
	// A zero value in any of these decides with no evidence. Beta = 0 makes the
	// Count >= Beta test in Tick true before a single vote is counted; K = 0 or
	// Alpha = 0 puts the vote threshold at 0, which yesVotes = 0 already meets.
	// Config arrives from callers and files, so it is checked here rather than
	// assumed.
	if cfg.K < 1 {
		return Wave[T]{}, fmt.Errorf("wave: K must be at least 1, got %d", cfg.K)
	}
	if cfg.Beta < 1 {
		return Wave[T]{}, fmt.Errorf("wave: Beta must be at least 1, got %d", cfg.Beta)
	}
	// Alpha is the fixed-threshold ratio and is unused under FPC, where the
	// selector derives the threshold from ThetaMin/ThetaMax instead.
	if !cfg.EnableFPC && (cfg.Alpha <= 0 || cfg.Alpha > 1) {
		return Wave[T]{}, fmt.Errorf("wave: Alpha must be in (0, 1], got %v", cfg.Alpha)
	}

	// Initialize FPC selector if enabled
	var fpcSel *fpc.Selector
	if cfg.EnableFPC {
		thetaMin := cfg.ThetaMin
		if thetaMin == 0 {
			thetaMin = 0.5 // Default
		}
		thetaMax := cfg.ThetaMax
		if thetaMax == 0 {
			thetaMax = 0.8 // Default
		}
		var err error
		fpcSel, err = fpc.NewSelector(thetaMin, thetaMax, cfg.FPCSeed)
		if err != nil {
			return Wave[T]{}, err
		}
	}

	return Wave[T]{
		cfg:         cfg,
		cut:         cut,
		tx:          tx,
		fpcSelector: fpcSel,
		phase:       0,
		states:      make(map[T]*WaveState),
		prefs:       make(map[T]bool),
	}, nil
}

// Tick performs one round of sampling and threshold checking for an item
func (w *Wave[T]) Tick(ctx context.Context, item T) {
	// Get current state or create new one
	w.mu.Lock()
	state, exists := w.states[item]
	if !exists {
		state = &WaveState{Decided: false, Result: types.DecideUndecided, Count: 0}
		w.states[item] = state
	}

	// Skip if already decided
	if state.Decided {
		w.mu.Unlock()
		return
	}
	w.mu.Unlock()

	// Cut light rays (sample peers) and request votes
	peers := w.cut.Sample(w.cfg.K)
	votes := w.tx.RequestVotes(ctx, peers, item)

	// Count votes
	yesVotes := 0
	totalVotes := 0

	// Collect votes with timeout
	timeout := time.After(w.cfg.RoundTO)
	for {
		select {
		case vote := <-votes:
			totalVotes++
			if vote.Prefer {
				yesVotes++
			}
			// Break if we have enough votes
			if totalVotes >= w.cfg.K {
				goto countVotes
			}
		case <-timeout:
			goto countVotes
		case <-ctx.Done():
			return
		}
	}

countVotes:
	if totalVotes == 0 {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	// Increment phase for FPC
	w.phase++

	// Calculate threshold using FPC or fixed Alpha
	var threshold int
	if w.fpcSelector != nil {
		threshold = w.fpcSelector.SelectThreshold(w.phase, w.cfg.K)
	} else {
		// Ceil, matching config.AlphaForK and fpc.Selector.SelectThreshold.
		// Truncating put every profile one vote under its declared
		// AlphaPreference: K=20 Alpha=0.69 gave 13 where 14 is declared, K=21
		// gave 14 for 15, K=11 gave 7 for 8 — a 65.0% threshold on a chain
		// configured for 69%.
		threshold = int(math.Ceil(float64(w.cfg.K) * w.cfg.Alpha))
	}

	currentPref := w.prefs[item]

	if yesVotes >= threshold {
		// Strong preference for yes
		w.prefs[item] = true
		if currentPref {
			// Consecutive confirmation
			state.Count++
		} else {
			// Preference switch
			state.Count = 1
		}
	} else if (totalVotes - yesVotes) >= threshold {
		// Strong preference for no
		w.prefs[item] = false
		if !currentPref {
			// Consecutive confirmation
			state.Count++
		} else {
			// Preference switch
			state.Count = 1
		}
	} else {
		// No strong preference, reset count
		state.Count = 0
	}

	// Check for decision
	if state.Count >= w.cfg.Beta {
		state.Decided = true
		if w.prefs[item] {
			state.Result = types.DecideAccept
		} else {
			state.Result = types.DecideReject
		}
	}
}

// Threshold reports the votes a round at this phase must see before it moves.
// Under FPC the number is drawn from the epoch seed, so two validators holding
// the same seed demand the same majority; the fixed-Alpha branch is the same
// number for every phase. Reads only immutable configuration, so it takes no
// lock and can be asked before a round runs.
func (w *Wave[T]) Threshold(phase uint64) int {
	if w.fpcSelector != nil {
		return w.fpcSelector.SelectThreshold(phase, w.cfg.K)
	}
	return int(math.Ceil(float64(w.cfg.K) * w.cfg.Alpha))
}

// State returns the current polling state of an item
func (w *Wave[T]) State(item T) (*WaveState, bool) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	state, exists := w.states[item]
	return state, exists
}

// Preference returns the current preference for an item
func (w *Wave[T]) Preference(item T) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.prefs[item]
}
