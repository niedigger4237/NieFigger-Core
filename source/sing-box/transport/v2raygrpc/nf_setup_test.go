package v2raygrpc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type nfPendingDialer struct {
	N.Dialer
	entered chan struct{}
}

func (d nfPendingDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	select {
	case d.entered <- struct{}{}:
	case <-ctx.Done():
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

// WithReturnConnectionError waits for the first usable transport. Both a
// canceled probe and a network reset must interrupt that wait.
func TestNFS52GRPCSetup(t *testing.T) {
	for _, action := range []string{"cancel", "reset"} {
		t.Run(action, func(t *testing.T) {
			lifetime, shutdown := context.WithCancel(t.Context())
			defer shutdown()
			d := nfPendingDialer{entered: make(chan struct{}, 1)}
			transport, err := NewClient(lifetime, d, M.ParseSocksaddr("127.0.0.1:443"), option.V2RayGRPCOptions{ServiceName: "local"}, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.Close()
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			dial := func(ctx context.Context) <-chan error {
				done := make(chan error, 1)
				go func() {
					conn, err := transport.DialContext(ctx)
					if conn != nil {
						conn.Close()
					}
					done <- err
				}()
				return done
			}
			owner := dial(request)
			select {
			case <-d.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("dial did not start")
			}
			waiter, leave := context.WithCancel(t.Context())
			waiting := dial(waiter)
			leave()
			select {
			case err := <-waiting:
				if !errors.Is(err, context.Canceled) {
					t.Error(err)
				}
			case <-time.After(time.Second):
				t.Error("waiter blocked by shared dial")
			}
			if action == "reset" {
				go transport.Close()
			} else {
				cancel()
			}
			select {
			case err := <-owner:
				if err == nil {
					t.Fatal("admitted canceled dial")
				}
			case <-time.After(time.Second):
				t.Error("handshake still blocked")
			}
		})
	}
}
