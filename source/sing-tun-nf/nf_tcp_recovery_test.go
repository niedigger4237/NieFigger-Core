package tun

import (
 "context"
 "errors"
 "net"
 "syscall"
 "sync"
 "testing"
 "time"
)

func TestNFTCPAcceptClassification(t *testing.T) {
 for _, err := range []error{syscall.EINTR, syscall.EMFILE, syscall.ENFILE, syscall.ECONNABORTED} {
  if !nfTransientAcceptError(err) { t.Errorf("expected transient: %v", err) }
 }
 for _, err := range []error{net.ErrClosed, errors.New("permanent")} {
  if nfTransientAcceptError(err) { t.Errorf("expected permanent: %v", err) }
 }
}

func TestNFTCPRelistenSamePort(t *testing.T) {
 for _, network := range []string{"tcp4", "tcp6"} {
  t.Run(network, func(t *testing.T) {
   address := "127.0.0.1:0"
   if network == "tcp6" { address = "[::1]:0" }
   old, err := net.Listen(network, address)
   if err != nil { if network == "tcp6" { t.Skip(err) }; t.Fatal(err) }
   defer old.Close()
   ctx, cancel := context.WithCancel(context.Background())
   defer cancel()
   s := &System{ctx: ctx, nfTCPContext: ctx, nfTCPCancel: cancel}
   if network == "tcp6" { s.tcpListener6 = old } else { s.tcpListener = old }
   want := old.Addr().String()
   next := s.nfReopenListener(old, network == "tcp6")
   if next == nil { t.Fatal("relisten failed") }
   defer next.Close()
   if next.Addr().String() != want { t.Fatal("listener port changed") }
   if network == "tcp6" && s.tcpListener6 != next || network == "tcp4" && s.tcpListener != next { t.Fatal("listener not published") }
   s.nfClosing.Store(true)
   if reopened := s.nfReopenListener(next, network == "tcp6"); reopened != nil { reopened.Close(); t.Fatal("reopened during shutdown") }
  })
 }
}

type nfRecoveryObservedListener struct {
	net.Listener
	closing chan struct{}
	once sync.Once
}

func (l *nfRecoveryObservedListener) Close() error {
	l.once.Do(func() { close(l.closing) })
	return l.Listener.Close()
}

func TestNFTCPConcurrentCloseRecovery(t *testing.T) {
	for _, network := range []string{"tcp4", "tcp6"} {
		t.Run(network, func(t *testing.T) {
			address := "127.0.0.1:0"
			if network == "tcp6" {
				address = "[::1]:0"
			}
			old, err := net.Listen(network, address)
			if err != nil {
				if network == "tcp6" { t.Skip(err) }
				t.Fatal(err)
			}
			defer old.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &System{ctx: ctx, nfTCPContext: ctx, nfTCPCancel: cancel}
			observed := &nfRecoveryObservedListener{Listener: old, closing: make(chan struct{})}
			if network == "tcp6" {
				s.tcpListener6 = observed
			} else {
				s.tcpListener = observed
			}
			want := old.Addr().String()
			s.nfAcceptWG.Add(1)
			go s.acceptLoop(observed, nil, network == "tcp6")
			// Force recovery through the real accept loop and close during retry.
			_ = old.Close()
			select {
			case <-observed.closing:
			case <-time.After(3*time.Second):
				t.Fatal("accept loop did not enter recovery")
			}
			done := make(chan error, 1)
			go func() { done <- s.Close() }()
			select {
			case err := <-done:
				if err != nil { t.Fatal(err) }
			case <-time.After(3*time.Second):
				t.Fatal("accept loop did not stop")
			}
			if s.tcpListener != nil || s.tcpListener6 != nil {
				t.Fatal("listener retained after close")
			}
			rebound, err := net.Listen(network, want)
			if err != nil { t.Fatalf("socket leaked: %v", err) }
			rebound.Close()
			if err := s.Close(); err != nil { t.Fatal(err) }
		})
	}
}
