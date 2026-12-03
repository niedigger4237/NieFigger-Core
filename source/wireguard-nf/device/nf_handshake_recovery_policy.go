package device

import "time"

const nfRecoveryMinInterval = 60 * time.Second

// Device-wide minimum spacing also bounds recovery after peer resets.
// The detector schedules successive candidates only from native retry events.
func nfRecoveryBackoff(attempt int) time.Duration {
	switch attempt {
	case 0: return 60 * time.Second
	case 1: return 120 * time.Second
	case 2: return 240 * time.Second
	default: return 300 * time.Second
	}
}

func nfRecoveryAllowed(expected, current uint64, enabled, running, candidate bool, last, now time.Time) bool {
	return enabled && running && candidate && expected == current &&
		(last.IsZero() || now.Sub(last) >= nfRecoveryMinInterval)
}

// The configured port is distinct from the actual assigned UDP port.
// Zero requests a new ephemeral port; explicitly configured ports stay fixed.
func nfRecoveryPort(configured uint16) uint16 {
	return configured
}

// A failed open must be repaired even if an in-flight authenticated packet
// arrived from the previous socket. Never touch a superseding bind.
func nfRecoveryRetryAllowed(expected, current uint64, enabled, running, contextActive bool) bool {
	return enabled && running && contextActive && expected == current
}

// Use a fresh handshake after a successful rebind, but respect the native
// rate limit. If a retry is already scheduled during that interval, keep it.
type nfRecoveryKickAction uint8

const (
	nfRecoveryKickSkip nfRecoveryKickAction = iota
	nfRecoveryKickNow
	nfRecoveryKickSchedule
)

func nfRecoveryHandshakeAction(running, candidate, pending bool, remaining time.Duration) nfRecoveryKickAction {
	if !running || !candidate {
		return nfRecoveryKickSkip
	}
	if remaining <= 0 {
		return nfRecoveryKickNow
	}
	if pending {
		return nfRecoveryKickSkip
	}
	return nfRecoveryKickSchedule
}

// A missed app-side wake notification must not suppress native recovery forever.
// This is a fail-open lease checked on existing events, never a periodic timer.
const nfRootIdleLease = 15 * time.Minute

func nfRootIdleDeadline(now time.Time, idle bool) int64 {
	if !idle {
		return 0
	}
	return now.Add(nfRootIdleLease).UnixNano()
}

func nfRootIdleActive(now time.Time, deadline int64) bool {
	return deadline > 0 && now.UnixNano() < deadline
}

// Escalation evidence belongs to one live failure epoch; restart cooldown
// survives Peer.Stop and changes of the detector epoch.
const (
	nfEscalationMinRebinds = 3
	nfEscalationMinAge = 5 * time.Minute
	nfEscalationMinInterval = 5 * time.Minute
)

// All device access is serialized by device.net.Lock.
type nfRecoveryEscalation struct {
	epoch uint64
	rebinds int
	lastRestart time.Time
}

func (e *nfRecoveryEscalation) eligible(epoch uint64, age time.Duration, now time.Time) bool {
	return epoch != 0 && e.epoch == epoch && e.rebinds >= nfEscalationMinRebinds &&
		age >= nfEscalationMinAge &&
		(e.lastRestart.IsZero() || now.Sub(e.lastRestart) >= nfEscalationMinInterval)
}

// Count admitted operations, never skipped candidates or short repair retries.
func (e *nfRecoveryEscalation) recordRebind(epoch uint64) {
	if epoch == 0 {
		return
	}
	if e.epoch != epoch {
		e.epoch = epoch
		e.rebinds = 0
	}
	if e.rebinds < nfEscalationMinRebinds {
		e.rebinds++
	}
}

// Consume restart admission before mutating the device.
func (e *nfRecoveryEscalation) claimRestart(epoch uint64, age time.Duration, now time.Time) bool {
	if !e.eligible(epoch, age, now) {
		return false
	}
	e.lastRestart = now
	e.rebinds = 0
	return true
}

// The restart requires the same live transport, an explicit opt-in and
// absence of device/network pause. Candidate age/evidence are checked separately.
func nfRecoveryRestartAllowed(expected, current uint64, enabled, running, paused, contextActive bool) bool {
	return enabled && running && !paused && contextActive && expected == current
}

// Bounded repair of an already committed restart, not another escalation.
// No timer is created on a healthy device.
func nfRecoveryUpRetryDelays() [3]time.Duration {
	return [3]time.Duration{250 * time.Millisecond, time.Second, 2 * time.Second}
}

func nfRecoveryUpRepairAllowed(expectedLifecycle, currentLifecycle, expectedBind, currentBind uint64,
	down, enabled, networkPaused, contextActive bool) bool {
	return expectedLifecycle == currentLifecycle && expectedBind == currentBind &&
		down && enabled && !networkPaused && contextActive
}

const nfDownRepairInterval = 60 * time.Second

// Traffic may request one repair per interval. A verified recovery of the
// physical network may bypass that delay; neither path schedules a poll.
func nfDownRepairDue(next, now time.Time, restored bool) bool {
	return restored || !now.Before(next)
}

// Invoke under net.Lock immediately before opening a recovery socket.
// Deferred traffic uses nil; fast repairs must match the failed open.
func nfRecoveryUpBindAllowed(expected *uint64, current uint64, down, enabled, networkPaused, contextActive bool) bool {
	return (expected == nil || *expected == current) && down && enabled && !networkPaused && contextActive
}
