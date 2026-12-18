package device

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

func TestNFAWGRecoveryBounded(t *testing.T) {
	now := time.Unix(1234, 0)
	a := new(nfAWGRecovery)
	if a.next(1, now) != 0 {
		t.Fatal("unsolicited trial")
	}
	a.arm(1, now)
	for _, want := range []int{0, 1, 2, 0, 0} {
		if got := a.next(1, now); got != want {
			t.Fatal(got, want)
		}
	}
	a.arm(2, now.Add(time.Minute))
	if a.next(2, now.Add(time.Minute)) != 0 || a.next(2, now.Add(time.Minute)) != 0 {
		t.Fatal("cooldown bypassed")
	}
	now = now.Add(5 * time.Minute)
	a.arm(3, now)
	if a.next(2, now) != 0 || a.next(3, now) != 0 || a.next(3, now) != 1 || a.next(3, now) != 2 {
		t.Fatal("generation")
	}
	a.record(3, 42, 2)
	if a.confirm(2, 42, now) || a.confirm(3, 41, now) || !a.confirm(3, 42, now) || a.confirm(3, 42, now) {
		t.Fatal("wrong confirmation")
	}
	now = now.Add(5 * time.Minute)
	a.arm(4, now)
	if a.next(4, now) != 0 || a.next(4, now) != 2 {
		t.Fatal("preferred was not retried after original")
	}
	a.record(4, 12, 2)
	if a.confirm(4, 12, now.Add(45*time.Second)) || a.next(4, now.Add(time.Minute)) != 0 {
		t.Fatal("stale trial")
	}
}

func TestNFAWGRecoveryConcurrent(t *testing.T) {
	a := new(nfAWGRecovery)
	now := time.Now()
	a.arm(1, now)
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			if c := a.next(1, now); c != 0 {
				a.record(1, uint32(i), c)
			}
			a.confirm(1, uint32(i), now)
		})
	}
	wg.Wait()
	if a.attempts > 3 {
		t.Fatal("attempt limit")
	}
}

// Age only the detector. The bind reopen, Noise response, payload and
// association of the trial with its receiver index are real loopback traffic.
func TestNFAWGRecoveryLoopback(t *testing.T) {
	a, b := newTestEndpoint(t), newTestEndpoint(t)
	defer a.Close()
	defer b.Close()
	d := a.device
	d.SetNieFiggerAWGInitialGenerator(func() ([]byte, error) { return []byte("original"), nil })
	d.SetNieFiggerAWGRecovery(func(index int) ([]byte, error) { return []byte("trial"), nil })
	local, remote := net.ParseIP("10.68.0.1"), net.ParseIP("10.68.0.2")
	connectPair(t, a, b, local, remote, "s1=16\ns2=12\n")
	d.EnableNieFiggerHandshakeDetection(true)
	d.EnableNieFiggerHandshakeRecovery(true)
	p := d.LookupPeer(b.pub)
	now := time.Now()
	p.nfHandshake.observe(now.Add(-31*time.Second), false)
	for i := 1; i <= 5; i++ {
		p.nfHandshake.observe(now.Add(time.Duration(i-6)*5*time.Second), true)
	}
	_, _, epoch := p.nfHandshake.observeCandidate(now, true)
	if epoch == 0 {
		t.Fatal("no evidence")
	}
	gen, ok, _ := d.nfRecoverBind(p, epoch, d.net.nfBindGeneration.Load(), false)
	if !ok {
		t.Fatal("bind did not reopen")
	}
	if _, choice := p.nfHandshakeTrial(true, gen); choice != 0 {
		t.Fatal("original must run first")
	}
	if err := p.SendHandshakeInitiation(true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.nfAWGRecovery.mu.Lock()
		success := d.nfAWGRecovery.preferred == 1
		d.nfAWGRecovery.mu.Unlock()
		if success {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no authenticated response")
		}
		time.Sleep(10 * time.Millisecond)
	}
	packet := buildIPv4Packet(local, remote, []byte("after trial"))
	a.tun.Inject(packet)
	if data, ok := b.tun.WaitReceived(5 * time.Second); !ok || string(data) != string(packet) {
		t.Fatal("no tunnel traffic")
	}
	_, choice := p.nfHandshakeTrial(true, gen)
	original, err := d.nfAWGInitialBuffer()
	if choice != 0 || err != nil || string(original[MessageEncapsulatingTransportSize:]) != "original" {
		t.Fatal("original profile changed")
	}
}

func TestNFAWGRecoveryOwnerAdmission(t *testing.T) {
	d, p, bind, _, _ := nfRecoveryTestDevice(t, 0)
	d.EnableNieFiggerHandshakeRecovery(false)
	d.EnableNieFiggerHandshakeRestart(false)
	d.SetNieFiggerAWGOwnerRecovery(func(int) ([]byte, error) { return []byte("trial"), nil })
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := d.BindUpdateFromRecoveryOwner(ctx); !errors.Is(err, context.Canceled) || len(bind.ports) != 0 {
		t.Fatal("canceled owner changed bind", err)
	}
	if err := d.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	if p.nfTrialLive(d.net.nfBindGeneration.Load()) {
		t.Fatal("ordinary bind update armed trial")
	}
	if err := d.BindUpdateFromRecoveryOwner(t.Context()); err != nil {
		t.Fatal(err)
	}
	gen := d.net.nfBindGeneration.Load()
	if !p.nfTrialLive(gen) || d.nfHandshakeRecoveryEnabled.Load() || d.nfHandshakeRestartEnabled.Load() {
		t.Fatal("owner window missing or autonomous recovery enabled")
	}
	if _, choice := p.nfHandshakeTrial(true, gen); choice != 0 {
		t.Fatal("first retry must use original")
	}
	if _, choice := p.nfHandshakeTrial(true, gen); choice != 1 {
		t.Fatal("owner did not admit first alternative")
	}
	d.nfAWGRecovery.observeOwnerTraffic(gen - 1)
	if !p.nfTrialLive(gen) {
		t.Fatal("stale receive canceled current owner window")
	}
	if !d.nfAWGRecovery.record(gen, 42, 1) || !d.nfAWGRecovery.confirm(gen, 42, time.Now()) || p.nfTrialLive(gen) {
		t.Fatal("authenticated trial did not end owner window")
	}
	if len(bind.ports) != 2 {
		t.Fatal("trial reopened the transport")
	}
	if err := d.BindUpdateFromRecoveryOwner(t.Context()); err != nil {
		t.Fatal(err)
	}
	if p.nfTrialLive(d.net.nfBindGeneration.Load()) || p.nfTrialLive(gen) {
		t.Fatal("cooldown or generation fence bypassed")
	}
	if len(bind.ports) != 3 {
		t.Fatal("unexpected transport recovery count")
	}
}

func TestNFAWGRecoveryOwnerFences(t *testing.T) {
	for _, mode := range []string{"ordinary", "closed", "failed", "peer removal", "authenticated data", "original response"} {
		t.Run(mode, func(t *testing.T) {
			d, p, bind, _, _ := nfRecoveryTestDevice(t, 0)
			d.EnableNieFiggerHandshakeRecovery(false)
			d.SetNieFiggerAWGOwnerRecovery(func(int) ([]byte, error) { return []byte("trial"), nil })
			if mode == "failed" {
				bind.failOpen = true
				if err := d.BindUpdateFromRecoveryOwner(t.Context()); err == nil || p.nfTrialLive(d.net.nfBindGeneration.Load()) {
					t.Fatal("failed bind armed trial")
				}
				return
			}
			if err := d.BindUpdateFromRecoveryOwner(t.Context()); err != nil {
				t.Fatal(err)
			}
			gen := d.net.nfBindGeneration.Load()
			switch mode {
			case "ordinary":
				if err := d.BindUpdate(); err != nil {
					t.Fatal(err)
				}
			case "closed":
				if err := d.BindClose(); err != nil {
					t.Fatal(err)
				}
			case "peer removal":
				d.peers.Lock()
				if p.nfTrialLive(gen) {
					t.Error("timer admitted during peer removal")
				}
				d.peers.Unlock()
				p.isRunning.Store(false)
			case "authenticated data":
				d.nfAWGRecovery.observeOwnerTraffic(gen)
			case "original response":
				if d.nfAWGRecovery.confirm(gen, 123, time.Now()) {
					t.Fatal("original response incorrectly credited as trial")
				}
			}
			if p.nfTrialLive(gen) || p.nfTrialLive(d.net.nfBindGeneration.Load()) {
				t.Fatal("obsolete owner window remained live")
			}
		})
	}
}

// Real Noise exchange, with no autonomous detector or restart. The logical
// owner reset grants the bounded window and authenticating the peer closes it.
func TestNFAWGRecoveryOwnerLoopback(t *testing.T) {
	a, b := newTestEndpoint(t), newTestEndpoint(t)
	defer a.Close()
	defer b.Close()
	d := a.device
	d.SetNieFiggerAWGInitialGenerator(func() ([]byte, error) { return []byte("original"), nil })
	d.SetNieFiggerAWGOwnerRecovery(func(int) ([]byte, error) { return []byte("trial"), nil })
	local, remote := net.ParseIP("10.69.0.1"), net.ParseIP("10.69.0.2")
	connectPair(t, a, b, local, remote, "s1=16\ns2=12\n")
	if err := d.BindUpdateFromRecoveryOwner(t.Context()); err != nil {
		t.Fatal(err)
	}
	p := d.LookupPeer(b.pub)
	gen := d.net.nfBindGeneration.Load()
	if !p.nfTrialLive(gen) {
		t.Fatal("no owner window")
	}
	if _, choice := p.nfHandshakeTrial(true, gen); choice != 0 {
		t.Fatal("original must run first")
	}
	if err := p.SendHandshakeInitiation(true); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		d.nfAWGRecovery.mu.Lock()
		success := d.nfAWGRecovery.preferred == 1 && !d.nfAWGRecovery.ownerWindow.Load()
		d.nfAWGRecovery.mu.Unlock()
		if success {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no authenticated owner trial response")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gen != d.net.nfBindGeneration.Load() {
		t.Fatal("trial performed an extra rebind")
	}
	packet := buildIPv4Packet(local, remote, []byte("after owner recovery"))
	a.tun.Inject(packet)
	if data, ok := b.tun.WaitReceived(5 * time.Second); !ok || string(data) != string(packet) {
		t.Fatal("no tunnel traffic")
	}
	original, err := d.nfAWGInitialBuffer()
	if err != nil || string(original[MessageEncapsulatingTransportSize:]) != "original" {
		t.Fatal("original profile changed")
	}
}
