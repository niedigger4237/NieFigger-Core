//go:build with_utls

package wireguard

import (
 "context"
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
 return func(ctx context.Context, raw net.Conn) (net.Conn, error) {
  c := utls.UClient(raw, &utls.Config{ServerName: serverName, InsecureSkipVerify: true}, utls.HelloChrome_Auto)
  if err := c.HandshakeContext(ctx); err != nil { return nil, err }
  // Match the upstream post-handshake pause, but allow cancellation.
  timer := time.NewTimer(100*time.Millisecond)
  defer timer.Stop()
  select {
  case <-ctx.Done(): return nil, ctx.Err()
  case <-timer.C: return c, nil
  }
 }
}
