//go:build with_utls && with_gvisor

package wireguard

import (
 "crypto/tls"
 "net"
 "net/http"
 "net/http/httptest"
 "testing"
)

func TestNFProtonTCPStealthEncryptedTunnel(t *testing.T) {
 // Borrow a test-only certificate. The TLS listener serves raw framed
 // WireGuard, not HTTP; the inner tunnel must still authenticate Noise keys.
 fixture:=httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter,*http.Request){}))
 cert:=fixture.TLS.Certificates[0]
 fixture.Close()
 protonTestEncryptedTunnel(t,TransportProtonStealth,"cover.example",func(listener net.Listener) net.Listener {
  return tls.NewListener(listener,&tls.Config{Certificates:[]tls.Certificate{cert},MinVersion:tls.VersionTLS12})
 })
}
