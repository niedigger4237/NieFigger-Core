package include

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	svc "github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
)

type nf67Startup struct {
	svc.Adapter
	ready, resume chan struct{}
	cleaned       atomic.Int32
}

func (p *nf67Startup) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStarted {
		close(p.ready)
		<-scope.Context().Done()
		<-p.resume
		// Simulate a resource whose constructor returned after cancellation.
		scope.Add(func() error { p.cleaned.Add(1); return nil })
	}
	return nil
}

func TestNFS67CancelStartup(t *testing.T) {
	r := ServiceRegistry()
	probe := &nf67Startup{Adapter: svc.NewAdapter("probe", "local"), ready: make(chan struct{}), resume: make(chan struct{})}
	svc.Register(r, "probe", func(context.Context, log.ContextLogger, string, struct{}) (adapter.Service, error) { return probe, nil })
	ctx := box.Context(t.Context(), InboundRegistry(), OutboundRegistry(), EndpointRegistry(), ProviderRegistry(), DNSTransportRegistry(), r, CertificateProviderRegistry())
	cfg := option.Options{Log: &option.LogOptions{Disabled: true}, Services: []option.Service{{Tag: "local", Type: "probe"}}}
	b, err := box.New(box.Options{Context: ctx, Options: cfg})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan error, 1)
	stop := make(chan error, 1)
	go func() { start <- b.Start() }()
	select {
	case <-probe.ready:
	case err := <-start:
		t.Fatalf("early return: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("start stalled")
	}
	go func() { stop <- b.Close() }()
	select {
	case err := <-stop:
		t.Errorf("shutdown returned before startup relinquished ownership: %v", err)
		stop <- err
	case <-time.After(30 * time.Millisecond):
	}
	close(probe.resume)
	select {
	case err := <-start:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("canceled Start returned %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancellation stalled")
	}
	select {
	case err := <-stop:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("close stalled")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if n := probe.cleaned.Load(); n != 1 {
		t.Fatalf("late resource closed %d times", n)
	}
}

func nf67Port(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestNFS67InboundShutdown(t *testing.T) {
	for _, active := range []bool{false, true} {
		t.Run(fmt.Sprintf("connected=%v", active), func(t *testing.T) {
			port := nf67Port(t)
			b, err := testAutoBox(t, Context(t.Context()), fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":%d}],"outbounds":[{"type":"direct","tag":"direct"}]}`, port))
			if err != nil {
				t.Fatal(err)
			}
			c, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err = c.Write([]byte{5, 1, 0}); err != nil {
				t.Fatal(err)
			}
			var buf [10]byte
			if _, err = io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 || buf[1] != 0 {
				t.Fatal("greeting", err)
			}
			if active {
				echo, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer echo.Close()
				n := echo.Addr().(*net.TCPAddr).Port
				if _, err = c.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(n >> 8), byte(n)}); err != nil {
					t.Fatal(err)
				}
				echo.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
				peer, err := echo.Accept()
				if err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
				peer.SetDeadline(time.Now().Add(3 * time.Second))
				if _, err = io.ReadFull(c, buf[:]); err != nil || buf[1] != 0 {
					t.Fatal("connect", err)
				}
				if _, err = c.Write([]byte("abc")); err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadFull(peer, buf[:3]); err != nil || string(buf[:3]) != "abc" {
					t.Fatal("data", err)
				}
			}
			if err = b.Close(); err != nil {
				t.Fatal(err)
			}
			c.SetReadDeadline(time.Now().Add(time.Second))
			if n, err := c.Read(buf[:]); n != 0 || err == nil || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("still open after Close: %d %v", n, err)
			}
		})
	}
}
