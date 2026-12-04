package field

import (
	"context"
	"time"

	"lux.network/consensus/core/types"
	"lux.network/consensus/protocol/prism"
	"lux.network/consensus/protocol/wave"
)

type VID interface{ comparable } // vertex id

// BlockView is enough for order-theory (parents + metadata).
type BlockView[V VID] interface {
	ID() V
	Parents() []V
	Author() types.NodeID
	Round() uint64
}

// Store exposes local DAG state for cert/skip scans and causal reads.
type Store[V VID] interface {
	Head() []V
	Get(V) (BlockView[V], bool)
	Children(V) []V
}

// Proposer builds a new vertex from frontier + sidecar votes, etc.
type Proposer[V VID] interface {
	Propose(ctx context.Context, parents []V) (V, error)
}

// Committer applies an ordered prefix decided by Field.
type Committer[V VID] interface {
	Commit(ctx context.Context, ordered []V) error
}

type Config struct {
	PollSize int
	Alpha    float64
	Beta     uint32
	RoundTO  time.Duration
}

type Driver[V VID] struct {
	cfg            Config
	wv             *wave.Wave[V]
	cut            prism.Cut[V]
	str            Store[V]
	prop           Proposer[V]
	com            Committer[V]
	committed      []V // Track committed vertices in order
	finalizedCache map[V]bool
}

func NewDriver[V VID](cfg Config, cut prism.Cut[V], tx wave.Transport[V], store Store[V], prop Proposer[V], com Committer[V]) *Driver[V] {
	// Normalise the whole invalid range, not just the zero value. wave.New
	// refuses K < 1, Beta < 1 and Alpha outside (0, 1]; a negative or
	// out-of-range field passes an `== 0` check, reaches that refusal, and —
	// since the error is not returned from here — leaves a zero Wave whose nil
	// state map panics on the first Tick.
	if cfg.PollSize < 1 {
		cfg.PollSize = 20
	}
	if cfg.Alpha <= 0 || cfg.Alpha > 1 {
		cfg.Alpha = 0.8
	}
	if cfg.Beta < 1 {
		cfg.Beta = 15
	}
	if cfg.RoundTO == 0 {
		cfg.RoundTO = 250 * time.Millisecond
	}

	wvVal, _ := wave.New[V](wave.Config{K: cfg.PollSize, Alpha: cfg.Alpha, Beta: cfg.Beta, RoundTO: cfg.RoundTO}, cut, tx)
	return &Driver[V]{
		cfg:            cfg,
		wv:             &wvVal,
		cut:            cut,
		str:            store,
		prop:           prop,
		com:            com,
		committed:      make([]V, 0),
		finalizedCache: make(map[V]bool),
	}
}

// OnObserve should be called by your networking layer as new vertices arrive.
// You can also plug DAG fast-path voting (flare) here if you embed it in vertex payloads.
func (d *Driver[V]) OnObserve(ctx context.Context, v V) {
	// optional: run local checks, update sampler health, etc.
	_ = ctx
	_ = v
}

// Tick runs one poll round over DAG heads, looks for cert/skip and commits the safe prefix.
func (d *Driver[V]) Tick(ctx context.Context) error {
	frontier := d.str.Head()
	if len(frontier) == 0 {
		return nil
	}

	// Drive thresholding on frontier candidates
	for _, v := range frontier {
		d.wv.Tick(ctx, v)
	}

	// Compute safe prefix: vertices that are finalized (decided accept) with all ancestors also finalized
	ordered := d.computeSafePrefix(frontier)
	if len(ordered) > 0 {
		if err := d.com.Commit(ctx, ordered); err != nil {
			return err
		}
		// Track committed vertices
		d.committed = append(d.committed, ordered...)
	}

	return nil
}

// computeSafePrefix returns vertices from the frontier that are finalized with all ancestors also finalized.
// This ensures we only commit vertices whose causal history is completely decided.
func (d *Driver[V]) computeSafePrefix(frontier []V) []V {
	var safe []V
	for _, v := range frontier {
		if d.isFullyFinalized(v) {
			safe = append(safe, v)
		}
	}
	return safe
}

// isFullyFinalized checks if a vertex and all its ancestors are finalized.
// Results are memoized in finalizedCache to avoid O(n^2) repeated DFS.
func (d *Driver[V]) isFullyFinalized(v V) bool {
	if cached, ok := d.finalizedCache[v]; ok {
		return cached
	}

	// Check this vertex is finalized
	state, exists := d.wv.State(v)
	if !exists || !state.Decided || state.Result != types.DecideAccept {
		d.finalizedCache[v] = false
		return false
	}

	// Check all parents are finalized (recursively)
	block, exists := d.str.Get(v)
	if !exists {
		d.finalizedCache[v] = false
		return false
	}
	for _, parent := range block.Parents() {
		if !d.isFullyFinalized(parent) {
			d.finalizedCache[v] = false
			return false
		}
	}

	d.finalizedCache[v] = true
	return true
}

// ClearFinalizedCache resets the finalization memoization cache.
// Call this on epoch rotation so stale entries do not persist.
func (d *Driver[V]) ClearFinalizedCache() {
	d.finalizedCache = make(map[V]bool)
}

// Start begins the Field engine operation
func (d *Driver[V]) Start(ctx context.Context) error {
	// Field engine is stateless and starts immediately
	return nil
}

// Stop ends the Field engine operation
func (d *Driver[V]) Stop(ctx context.Context) error {
	// Field engine is stateless and stops immediately
	return nil
}

// Propose proposes a new vertex with given parents (Nebula will use this)
func (d *Driver[V]) Propose(ctx context.Context, parents []V) (V, error) {
	return d.prop.Propose(ctx, parents)
}

// GetFrontier returns the current DAG frontier (tips)
func (d *Driver[V]) GetFrontier() []V {
	return d.str.Head()
}

// IsFinalized checks if a vertex is finalized
func (d *Driver[V]) IsFinalized(vertex V) bool {
	if state, exists := d.wv.State(vertex); exists {
		return state.Decided && state.Result == types.DecideAccept
	}
	return false
}

// GetCommittedVertices returns vertices that have been committed in order.
func (d *Driver[V]) GetCommittedVertices() []V {
	result := make([]V, len(d.committed))
	copy(result, d.committed)
	return result
}
