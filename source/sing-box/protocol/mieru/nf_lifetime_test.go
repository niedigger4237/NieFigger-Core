package mieru

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mieruclient "github.com/enfein/mieru/v3/apis/client"
	mieruserver "github.com/enfein/mieru/v3/apis/server"
)

func nfStartMieru(t *testing.T, transport string, dialer N.Dialer) (*Outbound, *adapter.Scope) {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	o := &Outbound{ctx: t.Context(), logger: logger, dialer: dialer, options: option.MieruOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 12345},
		Transport:     transport, UserName: "test", Password: "loopback"}}
	scope := adapter.NewScope(t.Context(), logger)
	if err := o.Start(adapter.StartStatePostStart, scope); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scope.Close() })
	return o, scope
}

func TestNFS572Stop(t *testing.T) {
	for _, transport := range []string{"TCP", "UDP"} {
		t.Run(transport, func(t *testing.T) {
			for i := range 16 {
				o, scope := nfStartMieru(t, transport, nil)
				client, err := o.readyClient(t.Context())
				if err != nil || !client.IsRunning() {
					t.Fatal("client not started", err)
				}
				var wg sync.WaitGroup
				for range 3 {
					wg.Go(func() {
						if err := scope.Close(); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				if client.IsRunning() {
					_ = client.Stop()
					t.Fatalf("client %d still running after scope close", i)
				}
				if _, err := o.readyClient(t.Context()); err == nil {
					t.Fatal("closed client published")
				}
			}
		})
	}
}

type nfHeldDialer struct {
	N.Dialer
	entered chan struct{}
}

func (d *nfHeldDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	close(d.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestNFS572CancelConnect(t *testing.T) {
	d := &nfHeldDialer{entered: make(chan struct{})}
	o, scope := nfStartMieru(t, "TCP", d)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		c, err := o.DialContext(ctx, "tcp", M.ParseSocksaddr("127.0.0.1:80"))
		if c != nil {
			_ = c.Close()
		}
		result <- err
	}()
	select {
	case <-d.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("dial not started")
	}
	closed := make(chan error, 1)
	go func() { closed <- scope.Close() }()
	for _, ch := range []chan error{result, closed} {
		select {
		case err := <-ch:
			if ch == result && err == nil {
				t.Fatal("successful dial after close")
			}
			if ch == closed && err != nil {
				t.Fatal(err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("scope did not interrupt pending dial")
		}
	}
}

type nfFailedServer struct {
	mieruserver.Server
	stopped int
}

func (s *nfFailedServer) Start() error    { return net.ErrClosed }
func (s *nfFailedServer) IsRunning() bool { return false }
func (s *nfFailedServer) Stop() error     { s.stopped++; return nil }

func TestNFS572StartupRollback(t *testing.T) {
	server := new(nfFailedServer)
	in := &Inbound{server: server}
	scope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	if err := in.Start(adapter.StartStateStart, scope); !errors.Is(err, net.ErrClosed) {
		t.Fatal(err)
	}
	_ = scope.Close()
	if server.stopped != 1 {
		t.Fatalf("partial startup cleaned %d times", server.stopped)
	}
}

type nfHandshakeClient struct {
	mieruclient.Client
	candidate net.Conn
	failure   error
}

func (c nfHandshakeClient) DialContext(context.Context, net.Addr) (net.Conn, error) {
	return c.candidate, c.failure
}

// Mieru can return the allocated session together with an error from the
// SOCKS handshake. Neither TCP nor UoT may lose that reference.
func TestNFS572DiscardFailedSession(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client := scopedClient{Client: nfHandshakeClient{candidate: a, failure: io.ErrUnexpectedEOF}, lifetime: t.Context()}
	if c, err := client.DialContext(t.Context(), &net.TCPAddr{}); c != nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(c, err)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer still open after failure: %v", err)
	}
}
