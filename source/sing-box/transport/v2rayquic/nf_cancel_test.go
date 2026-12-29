//go:build with_quic

package v2rayquic

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type nfStalledDialer struct {
	N.Dialer
	entered chan struct{}
}

func (d nfStalledDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.entered <- struct{}{}
	<-ctx.Done()
	return nil, context.Cause(ctx)
}

func TestNFS53CancelSetup(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "reset"}[reset], func(t *testing.T) {
			owner, stop := context.WithCancel(t.Context())
			defer stop()
			d := nfStalledDialer{entered: make(chan struct{}, 2)}
			c := &Client{ctx: owner, dialer: d}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			result := make(chan error, 2)
			go func() { _, err := c.DialContext(ctx); result <- err }()
			<-d.entered
			waiter, leave := context.WithCancel(t.Context())
			go func() { _, err := c.DialContext(waiter); result <- err }()
			leave()
			select {
			case err := <-result:
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Error("canceled waiter still blocked")
			}
			if reset {
				go c.Close()
			} else {
				cancel()
			}
			select {
			case err := <-result:
				if err == nil {
					t.Fatal("published canceled attempt")
				}
			case <-time.After(time.Second):
				t.Error("setup outlived request or reset")
			}
			stop()
			if len(d.entered) != 0 {
				t.Error("canceled waiter redialed")
			}
		})
	}
}
