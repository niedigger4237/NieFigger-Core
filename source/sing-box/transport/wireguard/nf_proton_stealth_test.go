//go:build with_utls

package wireguard

import (
 "context"
 "crypto/tls"
 "fmt"
 "io"
 "strings"
 "net"
 "net/http"
 "net/http/httptest"
 "net/netip"
 "testing"
 "time"

 M "github.com/sagernet/sing/common/metadata"
)

func TestNFProtonTCPStealthValidation(t *testing.T) {
 o := EndpointOptions{Transport: TransportProtonStealth, Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("192.0.2.1:443")}}}
 for _, name := range []string{"", "192.0.2.1", "foo", "a..example", "https://example.com", "-a.example", "a.example."} {
  o.ProtonStealthServerName = name
  if err := validateWireGuardTransport(o); err == nil { t.Fatalf("accepted invalid name %q", name) }
 }
 o.ProtonStealthServerName = "auto"
 if err := validateWireGuardTransport(o); err != nil { t.Fatal(err) }
 o.ProtonStealthServerName = "cover.example"
 if err := validateWireGuardTransport(o); err != nil { t.Fatal(err) }
 o.Transport = TransportProtonTCP
 if err := validateWireGuardTransport(o); err == nil { t.Fatal("TLS settings accepted for plain TCP") }
}

func TestNFProtonTCPStealthTLSUpgrade(t *testing.T) {
 names := make(chan string, 1)
 s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
 s.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
  names <- hello.ServerName
  return nil, nil
 }}
 s.StartTLS()
 defer s.Close()
 ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
 defer cancel()
 raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", s.Listener.Addr().String())
 if err != nil { t.Fatal(err) }
 defer raw.Close()
 upgraded, err := newProtonStealthUpgrade("cover.example")(ctx, raw)
 if err != nil { t.Fatal(err) }
 defer upgraded.Close()
 select {
 case name := <-names: if name != "cover.example" { t.Fatal(name) }
 case <-ctx.Done(): t.Fatal(ctx.Err())
 }
}

func TestNFProtonTCPStealthBindSelection(t *testing.T) {
 d := &protonTestDialer{}
 e := &Endpoint{options: EndpointOptions{Context: context.Background(), Dialer:d, Transport:TransportProtonStealth, ProtonStealthServerName:"cover.example"}, peers: []peerConfig{{endpoint: netip.MustParseAddrPort("192.0.2.1:443")}}}
 b, native, err := e.selectBind()
 if err != nil || native { t.Fatalf("native=%v err=%v", native, err) }
 if tcp, ok := b.(*protonTCPBind); !ok || tcp.upgrade == nil { t.Fatal("missing TLS upgrade") }
 if d.calls.Load() != 0 { t.Fatal("bind selection opened network socket") }
}

func TestNFProtonTCPStealthRandomNames(t *testing.T) {
 for i:=0;i<100;i++ {
  name,err:=protonStealthRandomName()
  if err!=nil || !validProtonStealthServerName(name) { t.Fatalf("invalid generated name: %v",err) }
 }
}

func TestNFProtonTCPStealthCancelHandshake(t *testing.T) {
 client,server:=net.Pipe()
 defer client.Close()
 defer server.Close()
 ctx,cancel:=context.WithTimeout(t.Context(),100*time.Millisecond)
 defer cancel()
 if _,err:=newProtonStealthUpgrade("cover.example")(ctx,client);err==nil { t.Fatal("handshake with silent peer succeeded") }
 if ctx.Err()==nil { t.Fatal("expected deadline") }
}

func TestNFProtonTCPStealthTimeoutRotatesAndCancellationRetains(t *testing.T) {
 var logs []string
 upgrade := newProtonStealthUpgrade("cover.example", func(args ...any) { logs = append(logs, fmt.Sprint(args...)) })
 run := func(cancelImmediately bool) {
  t.Helper()
  a,b := net.Pipe()
  defer a.Close()
  defer b.Close()
  done := make(chan struct{})
  go func(){ defer close(done); _,_ = io.Copy(io.Discard,b) }()
  ctx,cancel := context.WithTimeout(t.Context(),100*time.Millisecond)
  defer cancel()
  if cancelImmediately { cancel() }
  if _,err := upgrade(ctx,a); err==nil { t.Fatal("silent peer succeeded") }
  _ = a.Close()
  <-done
 }
 run(false)
 run(true)
 run(false)
 run(false)
 var starts, failures []string
 for _,line:=range logs {
  if strings.Contains(line,"phase=start") { starts=append(starts,line) }
  if strings.Contains(line,"phase=failed") { failures=append(failures,line) }
 }
 if len(starts)!=4 || len(failures)!=4 { t.Fatal(logs) }
 for i, slot := range []string{"0","1","1","2"} {
  if !strings.Contains(starts[i],"fingerprint_slot="+slot+" ") || !strings.Contains(starts[i],"sni=cover.example ") { t.Fatal(starts) }
 }
 if !strings.Contains(failures[0],"reason=timeout") || !strings.Contains(failures[0],"rotate=true") || !strings.Contains(failures[0],"tls_rx_bytes=0") { t.Fatal(failures) }
 if !strings.Contains(failures[1],"reason=canceled") || !strings.Contains(failures[1],"rotate=false") { t.Fatal(failures) }
}
