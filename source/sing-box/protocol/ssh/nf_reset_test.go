package ssh

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/crypto/ssh"
)

type nfSetupDialer struct {
	N.Dialer
	entered chan struct{}
}

func (d nfSetupDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.entered <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestNFS55SSHReset(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	original := new(ssh.Client)
	s := &Outbound{client: original, clientConn: a, streams: 1}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := s.connect(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Error("borrowed canceled client")
	}
	s.InterfaceUpdated(t.Context())
	if s.client != nil || s.clientConn != nil {
		t.Error("stale client after network reset")
	}
}

func TestNFS55SSHCancelDial(t *testing.T) {
	d := nfSetupDialer{entered: make(chan struct{}, 2)}
	s := &Outbound{dialer: d}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := s.connect(ctx); done <- err }()
	<-d.entered
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { s.InterfaceUpdated(t.Context()) })
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("unexpected dial success")
		}
	case <-time.After(time.Second):
		cancel()
		<-done
		t.Error("reset did not interrupt handshake")
	}
	wg.Wait()
}
