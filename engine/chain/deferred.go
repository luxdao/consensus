// Copyright (C) 2019-2026, Lux Industries, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package chain

import (
	"crypto/sha256"
	"sync/atomic"
	"time"

	"github.com/luxfi/ids"
)

const (
	// maxDeferredCerts bounds the certificates held across all missing ancestors.
	maxDeferredCerts = 256
	// maxDeferredPerAncestor bounds the certificates waiting on one ancestor.
	maxDeferredPerAncestor = 8
	// deferredCertTTL is how long a certificate waits for its ancestor.
	deferredCertTTL = 10 * time.Minute
)

type deferredCert struct {
	id    [sha256.Size]byte
	bytes []byte
	at    time.Time
}

// deferCert remembers a certificate that already verified but could not finalize because
// ancestor is missing. It is bounded in total and per ancestor, expires after a TTL, and is
// deduplicated by the certificate's hash. The bytes are re-run through HandleIncomingCert, which
// verifies them again; holding them grants nothing.
func (t *Transitive) deferCert(ancestor ids.ID, certBytes []byte) {
	id := sha256.Sum256(certBytes)
	now := time.Now()
	t.deferredMu.Lock()
	defer t.deferredMu.Unlock()
	t.sweepDeferredLocked(now)
	for _, d := range t.deferred[ancestor] {
		if d.id == id {
			return
		}
	}
	total := 0
	for _, ds := range t.deferred {
		total += len(ds)
	}
	if total >= maxDeferredCerts || len(t.deferred[ancestor]) >= maxDeferredPerAncestor {
		return
	}
	if t.deferred == nil {
		t.deferred = make(map[ids.ID][]deferredCert)
	}
	t.deferred[ancestor] = append(t.deferred[ancestor], deferredCert{id: id, bytes: append([]byte(nil), certBytes...), at: now})
}

func (t *Transitive) sweepDeferredLocked(now time.Time) {
	for anc, ds := range t.deferred {
		kept := ds[:0]
		for _, d := range ds {
			if now.Sub(d.at) < deferredCertTTL {
				kept = append(kept, d)
			}
		}
		if len(kept) == 0 {
			delete(t.deferred, anc)
		} else {
			t.deferred[anc] = kept
		}
	}
}

// takeReady removes and returns the certificates whose ancestor is tracked again or finalized.
func (t *Transitive) takeReady() []deferredCert {
	t.deferredMu.Lock()
	t.sweepDeferredLocked(time.Now())
	ancestors := make([]ids.ID, 0, len(t.deferred))
	for anc := range t.deferred {
		ancestors = append(ancestors, anc)
	}
	t.deferredMu.Unlock()

	var ready []ids.ID
	t.mu.RLock()
	for _, anc := range ancestors {
		if p, ok := t.pendingBlocks[anc]; ok && !p.Decided {
			ready = append(ready, anc)
		} else if t.consensus.IsCommitted(anc) {
			ready = append(ready, anc)
		}
	}
	t.mu.RUnlock()

	var out []deferredCert
	t.deferredMu.Lock()
	defer t.deferredMu.Unlock()
	for _, anc := range ready {
		out = append(out, t.deferred[anc]...)
		delete(t.deferred, anc)
	}
	return out
}

// redriveDeferred re-runs certificates whose ancestor has arrived through the normal verified
// path (HandleIncomingCert). It does not nest: a redrive started inside a redrive is a no-op.
// Each certificate is attempted at most once per call, so the pass terminates even if an entry
// were left in the set.
func (rt *Runtime) redriveDeferred() {
	t := rt.Transitive
	t.deferredMu.Lock()
	if t.redriving || len(t.deferred) == 0 {
		t.deferredMu.Unlock()
		return
	}
	t.redriving = true
	t.deferredMu.Unlock()
	defer func() {
		t.deferredMu.Lock()
		t.redriving = false
		t.deferredMu.Unlock()
	}()
	attempted := make(map[[sha256.Size]byte]struct{})
	for {
		progress := false
		for _, c := range t.takeReady() {
			if _, done := attempted[c.id]; done {
				continue
			}
			attempted[c.id] = struct{}{}
			progress = true
			atomic.AddUint64(&t.redriveAttempts, 1)
			rt.HandleIncomingCert(c.bytes)
		}
		if !progress {
			return
		}
	}
}
