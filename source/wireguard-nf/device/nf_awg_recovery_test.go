package device

import (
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
