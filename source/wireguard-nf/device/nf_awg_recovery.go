package device

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// Only the existing S10 reopen owner arms a trial. No worker, timer, IPC
// mutation, extra handshake, or change to the authenticated peer.
type nfAWGRecovery struct {
	mu                           sync.Mutex
	generate                     func(int) ([]byte, error)
	ownerManaged                 bool // immutable after setup
	ownerWindow                  atomic.Bool
	generation                   uint64
	until, cooldown              time.Time
	attempts, preferred, pending int
	sender                       uint32
}

// Configure before starting the single peer. Index 1 or 2 selects an
// alternative. Zero always means the original, caller-owned profile.
func (d *Device) SetNieFiggerAWGRecovery(generate func(int) ([]byte, error)) {
	if generate != nil {
		d.nfAWGRecovery = &nfAWGRecovery{generate: generate}
	}
}

// Configure an opt-in detour trial before starting the peer. Unlike native
// recovery it cannot schedule a bind update, restart, or interface rescan.
func (d *Device) SetNieFiggerAWGOwnerRecovery(generate func(int) ([]byte, error)) {
	if generate != nil {
		d.nfAWGRecovery = &nfAWGRecovery{generate: generate, ownerManaged: true}
	}
}

// Only the external network recovery owner calls this entry point. Ordinary
// BindUpdate, socket errors and initial startup do not arm a trial.
func (d *Device) BindUpdateFromRecoveryOwner(ctx context.Context) error {
	d.net.Lock()
	defer d.net.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := d.nfBindUpdateWithOwnerLocked(nil, ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		d.nfAWGRecovery.invalidateOwnerWindow()
		return err
	}
	return nil
}

// Called after a successful bind open and before publishing receive routines.
func (d *Device) nfArmOwnerWindow(ctx context.Context, generation uint64) {
	a := d.nfAWGRecovery
	if ctx != nil && ctx.Err() == nil && a != nil && a.ownerManaged && d.isUp() && !d.nfRecoveryPaused() {
		if d.peers.TryRLock() {
			defer d.peers.RUnlock()
			if len(d.peers.keyMap) == 1 {
				a.arm(generation, time.Now())
			}
		}
	}
}

func (a *nfAWGRecovery) arm(generation uint64, now time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = 0
	a.until = time.Time{}
	a.ownerWindow.Store(false)
	if now.Before(a.cooldown) {
		return
	}
	a.generation = generation
	a.until = now.Add(45 * time.Second)
	a.cooldown = now.Add(5 * time.Minute)
	a.attempts = 0
	a.ownerWindow.Store(a.ownerManaged)
}

func (a *nfAWGRecovery) next(generation uint64, now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	if generation != a.generation || !now.Before(a.until) || a.attempts >= 3 {
		return 0
	}
	a.pending = 0
	a.attempts++
	// Give the repaired UDP bind one normal attempt before changing I1.
	if a.attempts == 1 {
		return 0
	}
	choice := a.attempts - 1
	if a.preferred == 2 {
		choice = 3 - choice
	}
	return choice
}

func (a *nfAWGRecovery) record(generation uint64, sender uint32, choice int) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generation != generation || a.until.IsZero() || choice < 1 || choice > 2 {
		return false
	}
	a.sender, a.pending = sender, choice
	return true
}

func (a *nfAWGRecovery) confirm(generation uint64, receiver uint32, now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if generation != a.generation || !now.Before(a.until) {
		return false
	}
	matched := a.pending != 0 && receiver == a.sender
	if matched {
		a.preferred = a.pending
	}
	// A valid response to the original profile also ends an owner window.
	if matched || a.ownerManaged {
		a.pending = 0
		a.until = time.Time{}
		a.ownerWindow.Store(false)
	}
	return matched
}

// Authenticated traffic on the new generation is sufficient to stop trials.
func (a *nfAWGRecovery) observeOwnerTraffic(generation uint64) {
	if a == nil || !a.ownerWindow.Load() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ownerManaged && a.generation == generation {
		a.pending = 0
		a.until = time.Time{}
		a.ownerWindow.Store(false)
	}
}

func (a *nfAWGRecovery) invalidateOwnerWindow() {
	if a == nil || !a.ownerWindow.Load() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = 0
	a.until = time.Time{}
	a.ownerWindow.Store(false)
}

func (a *nfAWGRecovery) ownerLive(generation uint64, now time.Time) bool {
	if !a.ownerWindow.Load() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !now.Before(a.until) {
		a.pending = 0
		a.until = time.Time{}
		a.ownerWindow.Store(false)
		return false
	}
	return a.generation == generation
}

func (peer *Peer) nfTrialLive(generation uint64) bool {
	d := peer.device
	if generation != d.net.nfBindGeneration.Load() {
		return false
	}
	if a := d.nfAWGRecovery; a != nil && a.ownerManaged {
		ctx := d.nfHandshakeRecoveryContext
		if ctx == nil || ctx.Err() != nil || !peer.timersActive() || d.nfRecoveryPaused() || !a.ownerLive(generation, time.Now()) {
			return false
		}
		// Removal holds peers.Lock while stopping timers. Never wait for it
		// from a handshake timer or while holding the bind read lock.
		if !d.peers.TryRLock() {
			return false
		}
		defer d.peers.RUnlock()
		return len(d.peers.keyMap) == 1 && d.peers.keyMap[peer.handshake.remoteStatic] == peer
	}
	if !d.nfRecoveryLive(peer) || nfRootHandoverPending(d.nfHandshakeRecoveryContext) {
		return false
	}
	h := &peer.nfHandshake
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.active.Load() && h.reopened && h.reported
}

func (peer *Peer) nfHandshakeTrial(retry bool, generation uint64) ([]byte, int) {
	d := peer.device
	a := d.nfAWGRecovery
	if retry && a != nil && peer.nfTrialLive(generation) {
		if choice := a.next(generation, time.Now()); choice != 0 {
			packet, err := a.generate(choice)
			if err == nil && len(packet) > 0 && len(packet) <= 1250 && peer.nfTrialLive(generation) {
				b := make([]byte, MessageEncapsulatingTransportSize+len(packet))
				copy(b[MessageEncapsulatingTransportSize:], packet)
				return b, choice
			}
			d.log.Verbosef("AWG recovery: trial unavailable, retaining original profile")
		}
	}
	return nil, 0
}
