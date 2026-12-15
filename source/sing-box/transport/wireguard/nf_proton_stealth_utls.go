//go:build with_utls

package wireguard

import (
 "context"
 "crypto/rand"
 "math/big"
 "sync/atomic"
 "net"
 "time"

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
func newProtonStealthUpgrade(serverName string) func(context.Context, net.Conn) (net.Conn, error) {
 // Keep retry state local to this bind, never global across profiles.
 var next atomic.Uint32
 hellos := []utls.ClientHelloID{utls.HelloChrome_Auto, utls.HelloChrome_120_PQ, utls.HelloChrome_115_PQ, utls.HelloChrome_133}
 return func(ctx context.Context, raw net.Conn) (net.Conn, error) {
  name := serverName
  if name == "auto" {
   var err error
   name, err = protonStealthRandomName()
   if err != nil { return nil, err }
  }
  index := next.Load() % uint32(len(hellos))
  c := utls.UClient(raw, &utls.Config{ServerName: name, InsecureSkipVerify: true}, hellos[index])
  if err := c.HandshakeContext(ctx); err != nil {
   if ctx.Err() == nil { next.Store((index+1)%uint32(len(hellos))) }
   return nil, err
  }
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
