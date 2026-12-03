package device

import (
	"testing"
	"time"
)

func TestNieFiggerRecoveryAdmission(t *testing.T) {
	now := time.Now()
	if !nfRecoveryAllowed(1, 1, true, true, true, time.Time{}, now) {
		t.Fatal("eligible current request rejected")
	}
	for _, v := range []struct{ enabled, running, candidate bool }{
		{false, true, true}, {true, false, true}, {true, true, false},
	} {
		if nfRecoveryAllowed(1, 1, v.enabled, v.running, v.candidate, time.Time{}, now) {
			t.Fatal("ineligible request accepted")
		}
	}
	if nfRecoveryAllowed(1, 2, true, true, true, time.Time{}, now) {
		t.Fatal("superseded network bind accepted")
	}
	if nfRecoveryAllowed(1, 1, true, true, true, now.Add(-59*time.Second), now) {
		t.Fatal("cooldown bypassed")
	}
	if !nfRecoveryAllowed(1, 1, true, true, true, now.Add(-60*time.Second), now) {
		t.Fatal("cooldown did not expire")
	}
}

func TestNieFiggerRecoveryPort(t *testing.T) {
	if nfRecoveryPort(0) != 0 || nfRecoveryPort(51820) != 51820 {
		t.Fatal("configured port must be preserved")
	}
}

func TestNieFiggerRecoveryEpisode(t *testing.T) {
	var d nfHandshakeDetector
	now := time.Now()
	d.observe(now, false)
	var epoch uint64
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(now.Add(time.Duration(i)*5*time.Second), true)
	}
	if !d.isCandidate(epoch) {
		t.Fatal("eligible episode missing")
	}
	d.reset()
	if d.isCandidate(epoch) {
		t.Fatal("authenticated packet did not invalidate pending recovery")
	}
	d.observe(now.Add(time.Minute), false)
	var next uint64
	for i := 1; i <= 6; i++ {
		_, _, next = d.observeCandidate(now.Add(time.Minute+time.Duration(i)*5*time.Second), true)
	}
	if next == epoch || d.isCandidate(epoch) || !d.isCandidate(next) {
		t.Fatal("old episode authorized a new request")
	}
}

func TestNieFiggerRecoveryBackoff(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	var reports []int
	for second := 5; second <= 1100; second += 5 {
		if _, _, epoch := d.observeCandidate(start.Add(time.Duration(second)*time.Second), true); epoch != 0 {
			reports = append(reports, second)
		}
	}
	want := []int{30, 90, 210, 450, 750, 1050}
	if len(reports) != len(want) { t.Fatalf("reports=%v", reports) }
	for i := range want {
		if reports[i] != want[i] { t.Fatalf("reports=%v", reports) }
	}
	d.reset()
	d.observe(start.Add(1200*time.Second), false)
	for i := 1; i <= 6; i++ {
		_, _, epoch := d.observeCandidate(start.Add(time.Duration(1200+i*5)*time.Second), true)
		if (epoch != 0) != (i == 6) { t.Fatalf("reset retry %d epoch=%d", i, epoch) }
	}
}

func TestNieFiggerRecoveryRepairFence(t *testing.T) {
	if !nfRecoveryRetryAllowed(2, 2, true, true, true) ||
		nfRecoveryRetryAllowed(2, 3, true, true, true) ||
		nfRecoveryRetryAllowed(2, 2, true, false, true) ||
		nfRecoveryRetryAllowed(2, 2, true, true, false) ||
		nfRecoveryRetryAllowed(2, 2, false, true, true) {
		t.Fatal("repair admission must require the same live enabled bind")
	}
}

func TestNieFiggerRecoveryForceHandshake(t *testing.T) {
	if nfRecoveryHandshakeAction(true, true, false, 0) != nfRecoveryKickNow ||
		nfRecoveryHandshakeAction(true, true, true, -time.Second) != nfRecoveryKickNow ||
		nfRecoveryHandshakeAction(true, true, true, time.Second) != nfRecoveryKickSkip ||
		nfRecoveryHandshakeAction(true, true, false, time.Second) != nfRecoveryKickSchedule ||
		nfRecoveryHandshakeAction(true, false, false, 0) != nfRecoveryKickSkip ||
		nfRecoveryHandshakeAction(false, true, false, 0) != nfRecoveryKickSkip {
		t.Fatal("fresh handshake must respect native rate limit and existing timer")
	}
}

func TestNieFiggerRecoveryAuthenticatedConfirmation(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	var epoch uint64
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(start.Add(time.Duration(i)*5*time.Second), true)
	}
	if !d.markReopened(epoch) || !d.reset() || d.reset() || d.markReopened(epoch) {
		t.Fatal("confirmation must follow a completed current reopen and be consumed once")
	}
	d.observe(start.Add(time.Minute), false)
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(start.Add(time.Minute+time.Duration(i)*5*time.Second), true)
	}
	if d.reset() {
		t.Fatal("failed/unattempted reopen must not claim success")
	}
}

func TestNieFiggerRecoveryUnderlayRefill(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	if d.refill(start) {
		t.Fatal("healthy peer must not acquire failure state")
	}
	d.observe(start, false)
	var old uint64
	for i := 1; i <= 6; i++ {
		_, _, old = d.observeCandidate(start.Add(time.Duration(i)*5*time.Second), true)
	}
	if !d.isCandidate(old) || !d.refill(start.Add(31*time.Second)) || d.isCandidate(old) {
		t.Fatal("network restoration must invalidate prior candidate")
	}
	_, _, next := d.observeCandidate(start.Add(32*time.Second), true)
	if next == 0 || next == old || !d.isCandidate(next) {
		t.Fatal("active failure should be eligible on next retry")
	}
	if _, _, epoch := d.observeCandidate(start.Add(33*time.Second), true); epoch != 0 {
		t.Fatal("refill must restore backoff")
	}
	if d.refill(start.Add(5*time.Minute)) {
		t.Fatal("stale failure must not be revived")
	}
}

func TestNieFiggerRecoveryRootIdleLease(t *testing.T) {
	now := time.Now()
	deadline := nfRootIdleDeadline(now, true)
	if !nfRootIdleActive(now, deadline) ||
		!nfRootIdleActive(now.Add(nfRootIdleLease-time.Second), deadline) ||
		nfRootIdleActive(now.Add(nfRootIdleLease), deadline) ||
		nfRootIdleActive(now, nfRootIdleDeadline(now, false)) {
		t.Fatal("root idle hint must expire or clear on wake")
	}
}

func TestNieFiggerRecoveryFreshResolveOnce(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	var epoch uint64
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(start.Add(time.Duration(i)*5*time.Second), true)
	}
	if d.takeFreshResolve() || !d.markReopened(epoch) || !d.takeFreshResolve() || d.takeFreshResolve() {
		t.Fatal("fresh lookup must be armed only by a successful reopen and consumed once")
	}
	if !d.markReopened(epoch) {
		t.Fatal("candidate lost")
	}
	d.reset()
	if d.takeFreshResolve() {
		t.Fatal("authenticated response or stop must cancel the pending lookup")
	}
	d.observe(start.Add(time.Minute), false)
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(start.Add(time.Minute+time.Duration(i)*5*time.Second), true)
	}
	if !d.markReopened(epoch) || !d.refill(start.Add(91*time.Second)) || d.takeFreshResolve() {
		t.Fatal("underlay refill must invalidate an old fresh lookup")
	}
}

func TestNieFiggerRecoveryEscalationThreshold(t *testing.T) {
	var e nfRecoveryEscalation
	now := time.Now()
	e.recordRebind(1)
	e.recordRebind(1)
	if e.eligible(1, 10*time.Minute, now) {
		t.Fatal("two rebinds are insufficient")
	}
	e.recordRebind(1)
	if e.eligible(1, 5*time.Minute-time.Second, now) ||
		!e.eligible(1, 5*time.Minute, now) {
		t.Fatal("require both age and rebind count")
	}
	e.recordRebind(1)
	if e.rebinds != nfEscalationMinRebinds {
		t.Fatal("evidence counter must saturate")
	}
	if e.eligible(0, time.Hour, now) || e.eligible(2, time.Hour, now) {
		t.Fatal("invalid or superseded epoch must not escalate")
	}
}

func TestNieFiggerRecoveryEscalationCooldown(t *testing.T) {
	var e nfRecoveryEscalation
	now := time.Now()
	for i := 0; i < 3; i++ { e.recordRebind(1) }
	if !e.claimRestart(1, 5*time.Minute, now) ||
		e.claimRestart(1, 5*time.Minute, now) {
		t.Fatal("restart admission must be consumed once")
	}
	for i := 0; i < 3; i++ { e.recordRebind(2) }
	if e.eligible(2, 5*time.Minute, now.Add(299*time.Second)) ||
		!e.eligible(2, 5*time.Minute, now.Add(300*time.Second)) ||
		e.eligible(2, time.Hour, now.Add(-time.Second)) {
		t.Fatal("restart cooldown must survive a new epoch and reject clock reversal")
	}
	e.recordRebind(3)
	if e.rebinds != 1 || e.eligible(3, time.Hour, now.Add(time.Hour)) {
		t.Fatal("new epoch must discard old failure evidence")
	}
}

func TestNieFiggerRecoveryEscalationCandidateAge(t *testing.T) {
	var d nfHandshakeDetector
	now := time.Now()
	d.observe(now, false)
	var epoch uint64
	for i := 1; i <= 6; i++ {
		_, _, epoch = d.observeCandidate(now.Add(time.Duration(i)*5*time.Second), true)
	}
	if age, ok := d.candidateAge(epoch, now.Add(31*time.Second)); !ok || age != 31*time.Second {
		t.Fatal("live failure age not preserved")
	}
	if _, ok := d.candidateAge(epoch, now.Add(91*time.Second)); ok {
		t.Fatal("idle failure must not authorize escalation")
	}
	d.reset()
	if _, ok := d.candidateAge(epoch, now.Add(31*time.Second)); ok {
		t.Fatal("authenticated response or stop invalidates candidate")
	}
}

func TestNieFiggerRecoveryRestartAdmission(t *testing.T) {
	if !nfRecoveryRestartAllowed(7, 7, true, true, false, true) {
		t.Fatal("current enabled running device rejected")
	}
	for _, flags := range []struct {
		enabled, running, paused, contextActive bool
	}{
		{false, true, false, true},
		{true, false, false, true},
		{true, true, true, true},
		{true, true, false, false},
	} {
		if nfRecoveryRestartAllowed(7, 7, flags.enabled, flags.running, flags.paused, flags.contextActive) {
			t.Fatal("unsafe restart admitted")
		}
	}
	if nfRecoveryRestartAllowed(7, 8, true, true, false, true) {
		t.Fatal("superseded bind must not restart")
	}
}

func TestNieFiggerRecoveryUpRepairFence(t *testing.T) {
	if !nfRecoveryUpRepairAllowed(7, 7, 11, 11, true, true, false, true) {
		t.Fatal("current failed restart must be repairable")
	}
	if nfRecoveryUpRepairAllowed(7, 8, 11, 11, true, true, false, true) ||
		nfRecoveryUpRepairAllowed(7, 7, 11, 12, true, true, false, true) ||
		nfRecoveryUpRepairAllowed(7, 7, 11, 11, false, true, false, true) ||
		nfRecoveryUpRepairAllowed(7, 7, 11, 11, true, false, false, true) ||
		nfRecoveryUpRepairAllowed(7, 7, 11, 11, true, true, true, true) ||
		nfRecoveryUpRepairAllowed(7, 7, 11, 11, true, true, false, false) {
		t.Fatal("superseded, stopped, paused or cancelled repair admitted")
	}
}

func TestNieFiggerRecoveryUpRepairBudget(t *testing.T) {
	delays := nfRecoveryUpRetryDelays()
	if len(delays) != 3 || delays[0] != 250*time.Millisecond ||
		delays[1] != time.Second || delays[2] != 2*time.Second {
		t.Fatal("repair budget changed")
	}
	var total time.Duration
	for _, delay := range delays { total += delay }
	if total != 3250*time.Millisecond {
		t.Fatal("repair wait budget must be bounded")
	}
}

func TestNieFiggerRecoveryDeferredUpDue(t *testing.T) {
	now := time.Now()
	next := now.Add(nfDownRepairInterval)
	if nfDownRepairDue(next, now, false) ||
		nfDownRepairDue(next, next.Add(-time.Nanosecond), false) ||
		!nfDownRepairDue(next, next, false) ||
		!nfDownRepairDue(next, now, true) {
		t.Fatal("traffic must respect cooldown; verified network recovery may bypass it")
	}
}

func TestNieFiggerRecoveryExhaustedContinuation(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	var epoch uint64
	for i := 1; i <= 42; i++ {
		if _, _, candidate := d.observeCandidate(start.Add(time.Duration(i)*5*time.Second), true); candidate != 0 {
			epoch = candidate
		}
	}
	end := start.Add(210*time.Second)
	delay, ok := d.armExhausted(end)
	if !ok || delay != 240*time.Second {
		t.Fatalf("continuation must honor existing backoff: %v %v", delay, ok)
	}
	due := end.Add(delay)
	if d.resumeExhausted(due.Add(-time.Nanosecond)) || !d.resumeExhausted(due) || d.resumeExhausted(due) {
		t.Fatal("continuation must be due and consumed once")
	}
	d.observe(due, false)
	if _, age, candidate := d.observeCandidate(due.Add(5*time.Second), true); candidate != epoch || age != 455*time.Second {
		t.Fatal("intentional wait must preserve failure episode and backoff")
	}
}

func TestNieFiggerRecoveryExhaustedCancel(t *testing.T) {
	var d nfHandshakeDetector
	now := time.Now()
	if _, ok := d.armExhausted(now); ok {
		t.Fatal("healthy peer must not schedule continuation")
	}
	d.observe(now, false)
	d.observe(now.Add(5*time.Second), true)
	if delay, ok := d.armExhausted(now.Add(5*time.Second)); !ok || delay != nfRecoveryMinInterval {
		t.Fatal("short native round still requires bounded continuation")
	}
	d.reset()
	if _, ok := d.exhaustedDelay(now.Add(time.Hour)); ok || d.resumeExhausted(now.Add(time.Hour)) {
		t.Fatal("authenticated receive or stop must cancel")
	}
	d.observe(now.Add(time.Minute), false)
	d.armExhausted(now.Add(time.Minute))
	d.observe(now.Add(2*time.Minute), false)
	if _, ok := d.exhaustedDelay(now.Add(time.Hour)); ok {
		t.Fatal("ordinary handshake replaces queued continuation")
	}
}

func TestNieFiggerRecoveryUpBindFence(t *testing.T) {
	expected := uint64(11)
	if !nfRecoveryUpBindAllowed(&expected, 11, true, true, false, true) ||
		nfRecoveryUpBindAllowed(&expected, 12, true, true, false, true) {
		t.Fatal("fast repair must use exactly the failed bind generation")
	}
	if !nfRecoveryUpBindAllowed(nil, 12, true, true, false, true) {
		t.Fatal("new deferred event must use current bind")
	}
	if nfRecoveryUpBindAllowed(nil, 12, false, true, false, true) ||
		nfRecoveryUpBindAllowed(nil, 12, true, false, false, true) ||
		nfRecoveryUpBindAllowed(nil, 12, true, true, true, true) ||
		nfRecoveryUpBindAllowed(nil, 12, true, true, false, false) {
		t.Fatal("deferred event must still satisfy lifecycle and pause gates")
	}
}

func TestNieFiggerRecoveryRestartFreshOnce(t *testing.T) {
	var d nfHandshakeDetector
	if d.takeFreshResolve() {
		t.Fatal("ordinary peer must not bypass cache")
	}
	d.armRestartFreshResolve()
	if !d.takeFreshResolve() || d.takeFreshResolve() {
		t.Fatal("restart lookup must be consumed exactly once")
	}
	d.reset()
	d.armRestartFreshResolve()
	now := time.Now()
	d.observe(now, false)
	d.observe(now.Add(10*time.Minute), true)
	if !d.takeFreshResolve() || d.takeFreshResolve() {
		t.Fatal("new detector epoch must not discard or duplicate restart request")
	}
}

func TestNieFiggerRecoveryRestartFreshCancel(t *testing.T) {
	var d nfHandshakeDetector
	d.armRestartFreshResolve()
	d.reset()
	if d.takeFreshResolve() {
		t.Fatal("stop or authenticated response must cancel restart request")
	}
	d.armRestartFreshResolve()
	now := time.Now()
	d.observe(now, false)
	if !d.refill(now.Add(time.Second)) || !d.takeFreshResolve() {
		t.Fatal("underlay refill must preserve pending restart lookup")
	}
	d.reset()
	if d.takeFreshResolve() {
		t.Fatal("no request may leak into next peer lifetime")
	}
}

func TestNieFiggerRecoveryRestartConfirmation(t *testing.T) {
	var d nfHandshakeDetector
	if d.confirmRestart() {
		t.Fatal("ordinary handshake must not claim restart success")
	}
	d.armRestartConfirmation()
	now := time.Now()
	d.observe(now, false)
	d.refill(now.Add(time.Second))
	// A generic authenticated packet can reset rebind detection before
	// BeginSymmetricSession finishes. It is not a restart confirmation.
	d.reset()
	if !d.confirmRestart() || d.confirmRestart() {
		t.Fatal("native session completion must consume restart marker once")
	}
}

func TestNieFiggerRecoveryRestartConfirmationCancel(t *testing.T) {
	var d nfHandshakeDetector
	d.armRestartConfirmation()
	d.cancelRestartConfirmation()
	d.reset()
	if d.confirmRestart() {
		t.Fatal("stop must discard pending restart confirmation")
	}
	d.armRestartConfirmation()
	d.cancelRestartConfirmation()
	d.armRestartConfirmation()
	if !d.confirmRestart() || d.confirmRestart() {
		t.Fatal("new restart must have its own one-shot confirmation")
	}
}

func TestNieFiggerRecoveryExhaustedWakeSchedule(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	d.armExhausted(start)
	wake := start.Add(10*time.Second)
	var scheduled time.Duration
	mod := func(delay time.Duration) { scheduled = delay }
	if !d.scheduleExhausted(start, func() time.Duration { return 15*time.Minute }, mod) || scheduled != 15*time.Minute {
		t.Fatal("paused continuation must honor idle lease")
	}
	if !d.refill(wake) || !d.expediteExhausted(wake, mod) || scheduled != time.Millisecond {
		t.Fatal("verified wake must advance the pending continuation")
	}
	// A stale callback must use the current deadline, not the original
	// backoff. Its pause check is evaluated inside scheduleExhausted.
	if !d.scheduleExhausted(wake, func() time.Duration { return 0 }, mod) || scheduled != time.Millisecond {
		t.Fatal("late callback replaced wake deadline")
	}
	if !d.resumeExhausted(wake) {
		t.Fatal("wake must retain eligible failure")
	}
	if d.scheduleExhausted(wake, func() time.Duration { return 0 }, mod) || d.expediteExhausted(wake, mod) {
		t.Fatal("consumed request cannot rearm")
	}
}

func TestNieFiggerRecoveryExhaustedWakeCancellation(t *testing.T) {
	var d nfHandshakeDetector
	now := time.Now()
	d.observe(now, false)
	d.armExhausted(now)
	d.reset()
	mod := func(time.Duration) { t.Fatal("cancelled request scheduled") }
	if d.expediteExhausted(now, mod) || d.scheduleExhausted(now, func() time.Duration { return 0 }, mod) {
		t.Fatal("stop/authentication must cancel queued wake")
	}
}
