package tun

import (
 "context"
 "errors"
 "net"
 "syscall"
 "testing"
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
   s := &System{ctx: ctx}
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
