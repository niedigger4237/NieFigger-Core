//go:build with_utls

package wireguard

import (
 "context"
 "crypto/rand"
 "crypto/tls"
 "errors"
 "io"
 "math/big"
 "sync/atomic"
 "net"
 "time"

 tf "github.com/sagernet/sing-box/common/tlsfragment"
 utls "github.com/metacubex/utls"
)

const protonStealthAvailable = true

// The outer TLS layer of Proton Stealth is camouflage, not the authenticated
// VPN session. Proton's upstream uses a cover SNI and disables WebPKI checks
// for that layer. The inner WireGuard handshake must authenticate the
// configured peer public key before any user traffic can be decrypted.
// Do not reuse this policy for generic TLS outbounds.
// Reference: ProtonVPN/wireguard-go@8338bafb983efb9c2541eb5b68537fccdb204654,
// conn/bind_std_tcp.go, upgradeToTls.
func newProtonStealthUpgrade(serverName string, recordFragment bool, diagnostics ...func(...any)) func(context.Context, net.Conn) (net.Conn, error) {
 return newConfiguredProtonStealthUpgrade(EndpointOptions{ProtonStealthServerName:serverName,ProtonStealthRecordFragment:recordFragment}, diagnostics...)
}

func newConfiguredProtonStealthUpgrade(o EndpointOptions, diagnostics ...func(...any)) func(context.Context, net.Conn) (net.Conn, error) {
 // Keep retry state local to this bind, never global across profiles.
 var next atomic.Uint32
 var attempts atomic.Uint64
 hellos := []utls.ClientHelloID{utls.HelloChrome_Auto, utls.HelloChrome_120_PQ, utls.HelloChrome_115_PQ, utls.HelloChrome_133}
 return func(ctx context.Context, raw net.Conn) (net.Conn, error) {
  name := o.ProtonStealthServerName
  if name == "auto" {
   var err error
   name, err = protonStealthRandomName()
   if err != nil { return nil, err }
  }
  index := next.Load() % uint32(len(hellos))
  rotating := o.ProtonStealthFingerprint == "" || o.ProtonStealthFingerprint == "auto"
  switch o.ProtonStealthFingerprint {
  case "chrome_133": index=0
  case "chrome_120_pq": index=1
  case "chrome_115_pq": index=2
  }
  fingerprint := hellos[index].Str()
  if o.ProtonStealthFingerprint == "go" { fingerprint = "GoTLS" }
  attempt := attempts.Add(1)
  started := time.Now()
  // Log only handshake metadata, never TLS records, certificates or raw errors.
  report := func(args ...any) {
   if len(diagnostics) != 0 && diagnostics[0] != nil && protonTCPDiagnosticSample(attempt) {
    diagnostics[0](append([]any{"stealth handshake attempt=", attempt, " fingerprint=", fingerprint, " fingerprint_slot=", index, " sni=", name, " "}, args...)...)
   }
  }
  report("phase=start record_fragment=", o.ProtonStealthRecordFragment, " fragment=", o.ProtonStealthFragment, " padding=", o.ProtonStealthPadding)
  observed := &protonStealthHandshakeConn{Conn: raw}
  observed.enabled.Store(true)
  var outer net.Conn = observed
  if o.ProtonStealthRecordFragment || o.ProtonStealthFragment {
   // Reuse the existing TLS record-only adapter. Keep the observer below
   // it so diagnostics count actual wire bytes including record headers.
   outer = tf.NewConn(observed, ctx, o.ProtonStealthFragment, o.ProtonStealthRecordFragment, 0)
  }
  c, version, err := protonStealthHandshake(ctx, outer, name, hellos[index], o)
  observed.enabled.Store(false)
  if err != nil {
   // A handshake deadline is a failed attempt, not a user cancellation.
   // Keep the current fingerprint only when the operation was canceled.
   if ctx.Err() != nil { err = ctx.Err() }
   rotate := rotating && !errors.Is(err, context.Canceled)
   if rotate { next.Store((index+1)%uint32(len(hellos))) }
   report("phase=failed reason=", protonTCPDiagnosticError(err), " tls_tx_bytes=", observed.tx.Load(), " tls_rx_bytes=", observed.rx.Load(), " elapsed=", time.Since(started).Round(time.Millisecond), " rotate=", rotate)
   return nil, err
  }
  report("phase=complete tls_version=", version, " tls_tx_bytes=", observed.tx.Load(), " tls_rx_bytes=", observed.rx.Load(), " elapsed=", time.Since(started).Round(time.Millisecond))
  // Match the upstream post-handshake pause, but allow cancellation.
  timer := time.NewTimer(100*time.Millisecond)
  defer timer.Stop()
  select {
  case <-ctx.Done(): return nil, ctx.Err()
  case <-timer.C: return c, nil
  }
 }
}

 // The reference supports random syntactically valid DNS names without
 // resolving them. Use crypto/rand and propagate entropy failures.
func protonStealthRandomName() (string, error) {
 n, err := rand.Int(rand.Reader, big.NewInt(10))
 if err != nil { return "", err }
 label := make([]byte, 3+int(n.Int64()))
 for i := range label {
  x, err := rand.Int(rand.Reader, big.NewInt(26))
  if err != nil { return "", err }
  label[i] = 'a'+byte(x.Int64())
 }
 suffixes := []string{"com","net","org","it","fr","me","ru","cn","es","tr","top","xyz","info"}
 suffix, err := rand.Int(rand.Reader, big.NewInt(int64(len(suffixes))))
 if err != nil { return "", err }
 return string(label)+"."+suffixes[suffix.Int64()], nil
}

// Counts encrypted transport bytes only while the handshake is in progress.
// The wrapper stays under TLS but does not count subsequent tunnel traffic.
type protonStealthHandshakeConn struct {
 net.Conn
 enabled atomic.Bool
 tx atomic.Uint64
 rx atomic.Uint64
}

func (c *protonStealthHandshakeConn) Write(p []byte) (int, error) {
 n, err := c.Conn.Write(p)
 if err == nil && n != len(p) { err = io.ErrShortWrite }
 if n > 0 && c.enabled.Load() { c.tx.Add(uint64(n)) }
 return n, err
}

func (c *protonStealthHandshakeConn) Read(p []byte) (int, error) {
 n, err := c.Conn.Read(p)
 if n > 0 && c.enabled.Load() { c.rx.Add(uint64(n)) }
 return n, err
}

func protonStealthHandshake(ctx context.Context, conn net.Conn, name string, hello utls.ClientHelloID, o EndpointOptions) (net.Conn, uint16, error) {
 if o.ProtonStealthFingerprint == "go" {
  c := tls.Client(conn, &tls.Config{ServerName:name, InsecureSkipVerify:true})
  if err:=c.HandshakeContext(ctx);err!=nil { return nil,0,err }
  return c,c.ConnectionState().Version,nil
 }
 config:= &utls.Config{ServerName:name, InsecureSkipVerify:true}
 c:=utls.UClient(conn,config,hello)
 if o.ProtonStealthPadding != 0 {
  spec,err:=utls.UTLSIdToSpec(hello)
  if err!=nil { return nil,0,err }
  padding:= &utls.UtlsPaddingExtension{PaddingLen:int(o.ProtonStealthPadding),WillPad:true}
  found:=false
  for i,ext:=range spec.Extensions {
   if _,ok:=ext.(*utls.UtlsPaddingExtension);ok { spec.Extensions[i]=padding;found=true;break }
  }
  if !found {
   index:=len(spec.Extensions)
   for i,ext:=range spec.Extensions { if _,ok:=ext.(utls.PreSharedKeyExtension);ok { index=i;break } }
   spec.Extensions=append(spec.Extensions,nil)
   copy(spec.Extensions[index+1:],spec.Extensions[index:])
   spec.Extensions[index]=padding
  }
  c=utls.UClient(conn,config,utls.HelloCustom)
  if err=c.ApplyPreset(&spec);err!=nil { return nil,0,err }
 }
 if err:=c.HandshakeContext(ctx);err!=nil { return nil,0,err }
 return c,c.ConnectionState().Version,nil
}
