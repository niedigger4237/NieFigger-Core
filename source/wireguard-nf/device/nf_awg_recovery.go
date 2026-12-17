package device

import (
	"sync"
	"time"
)

// Only the existing S10 reopen owner arms a trial. No worker, timer, IPC
// mutation, extra handshake, or change to the authenticated peer.
type nfAWGRecovery struct {
	mu                           sync.Mutex
	generate                     func(int) ([]byte, error)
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

func (a *nfAWGRecovery) arm(generation uint64, now time.Time) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = 0
	a.until = time.Time{}
	if now.Before(a.cooldown) {
		return
	}
	a.generation = generation
	a.until = now.Add(45 * time.Second)
	a.cooldown = now.Add(5 * time.Minute)
	a.attempts = 0
}

func (a *nfAWGRecovery) next(generation uint64, now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pending = 0
	if generation != a.generation || !now.Before(a.until) || a.attempts >= 3 {
		return 0
	}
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

func (a *nfAWGRecovery) record(generation uint64, sender uint32, choice int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.generation == generation {
		a.sender, a.pending = sender, choice
	}
}

func (a *nfAWGRecovery) confirm(generation uint64, receiver uint32, now time.Time) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending == 0 || generation != a.generation || receiver != a.sender || !now.Before(a.until) {
		return false
	}
	a.preferred = a.pending
	a.pending = 0
	a.until = time.Time{}
	return true
}

func (peer *Peer) nfTrialLive(generation uint64) bool {
	d := peer.device
	if !d.nfRecoveryLive(peer) || nfRootHandoverPending(d.nfHandshakeRecoveryContext) ||
		generation != d.net.nfBindGeneration.Load() {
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
