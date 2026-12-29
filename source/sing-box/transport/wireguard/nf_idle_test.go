//go:build with_gvisor

package wireguard

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

type trackedListener struct {
	N.Dialer
	open, closed atomic.Int32
}

type trackedSocket struct {
	net.PacketConn
	owner *trackedListener
}

func (l *trackedListener) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	pc, err := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	l.open.Add(1)
	return &trackedSocket{pc, l}, nil
}
func (s *trackedSocket) Close() error {
	err := s.PacketConn.Close()
	s.owner.closed.Add(1)
	return err
}

func awaitClient(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("client lifecycle timeout")
		}
		time.Sleep(time.Millisecond)
	}
}

func idleToken(e *Endpoint) (uint64, bool) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	return e.managed.epoch, e.managed.timer != nil
}

func advanceIdle(t *testing.T, e *Endpoint) {
	t.Helper()
	token, ok := idleToken(e)
	if !ok {
		t.Fatal("no idle deadline")
	}
	e.expireIdle(token)
}

func TestNFS45AutomaticSuspend(t *testing.T) {
	o := clientOptions(t)
	o.NFIdleSuspend = time.Second
	l := &trackedListener{}
	o.Dialer = l
	o.Context = pause.WithDefaultManager(t.Context())
	p := service.FromContext[pause.Manager](o.Context)
	e := startClient(t, o)
	c, err := e.ListenPacket(t.Context(), clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	awaitClient(t, func() bool { return l.open.Load() == 1 })
	if _, ok := idleToken(e); ok {
		t.Fatal("idle timer on silent UDP")
	}
	_ = c.Close()
	awaitClient(t, func() bool { return !e.TransportReady() && l.closed.Load() == 1 })
	dev := e.device
	if dev == nil {
		t.Fatal("suspend destroyed device")
	}
	p.NetworkPause()
	if _, err = e.ListenPacket(t.Context(), clientTarget); err == nil {
		t.Fatal("opened while paused")
	}
	p.NetworkWake()
	e.updateNetworkPause()
	if err = e.RestartAfterInterfaceChange(); err != nil {
		t.Fatal(err)
	}
	if err = e.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	if e.TransportReady() || l.open.Load() != 1 {
		t.Fatal("network event woke idle device")
	}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			c, err := e.ListenPacket(t.Context(), clientTarget)
			if err != nil {
				t.Error(err)
				return
			}
			_ = c.Close()
		})
	}
	wg.Wait()
	awaitClient(t, func() bool { return l.open.Load() == 2 })
	if !e.TransportReady() || dev != e.device {
		t.Fatal("resume rebuilt device")
	}
	if err = e.Close(); err != nil {
		t.Fatal(err)
	}
	if l.closed.Load() != 2 {
		t.Fatal("listener leak", l.closed.Load())
	}
}

func TestNFS45OwnerGates(t *testing.T) {
	for _, owner := range []string{"pending", "chain", "udp", "forward"} {
		t.Run(owner, func(t *testing.T) {
			o := clientOptions(t)
			o.NFIdleSuspend = time.Hour
			e := startClient(t, o)
			if err := e.EnsureTransport(t.Context()); err != nil {
				t.Fatal(err)
			}
			stale, _ := idleToken(e)
			switch owner {
			case "pending":
				_, release, err := e.BeginDial(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				defer release()
			case "chain":
				e.PinChain(2)
			case "udp":
				s, err := e.DialContext(t.Context(), "udp", clientTarget)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
			case "forward":
				if err := e.WritePackets(nil); err != nil {
					t.Fatal(err)
				}
			}
			e.expireIdle(stale)
			if _, ok := idleToken(e); ok || !e.TransportReady() {
				t.Fatal("idle transition with owner")
			}
		})
	}
}

type nativeListener struct {
	N.Dialer
	fail atomic.Bool
}

func (d *nativeListener) UDPListenerControl() (control.Func, bool) {
	return func(_, _ string, _ syscall.RawConn) error {
		if d.fail.Load() {
			return errors.New("fixture: bind unavailable")
		}
		return nil
	}, true
}

func TestNFS45ResumeRetry(t *testing.T) {
	o := clientOptions(t)
	d := &nativeListener{}
	o.Dialer = d
	o.NFIdleSuspend = time.Hour
	e := startClient(t, o)
	if err := e.EnsureTransport(t.Context()); err != nil {
		t.Fatal(err)
	}
	advanceIdle(t, e)
	d.fail.Store(true)
	if err := e.EnsureTransport(t.Context()); err == nil || e.TransportReady() {
		t.Fatal("published failed bind")
	}
	d.fail.Store(false)
	if err := e.EnsureTransport(t.Context()); err != nil || !e.TransportReady() {
		t.Fatal("retry", err)
	}
}
