package wireguard

import (
	"context"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/device"
)

func TestNFPatch0025ClientBindRecoveryDiagnostics(t *testing.T) {
	l := &nfRecordedLogger{}
	bind := NewClientBind(context.Background(), l, &nf025Dialer{}, M.ParseSocksaddr("127.0.0.1:12345"))
	defer bind.Close()
	if _, _, err := bind.Open(0); err != nil { t.Fatal(err) }
	socket, err := bind.connect()
	if err != nil { t.Fatal(err) }
	if l.message != "WireGuard client bind: socket opened" { t.Fatal(l.message) }
	bind.retireFailedSocket(socket, "write")
	if l.message != "WireGuard client bind: socket retired after write failure" { t.Fatal(l.message) }
	l.message = ""
	bind.retireFailedSocket(socket, "read")
	if l.message != "" { t.Fatal("duplicate retirement", l.message) }
	if _, err := bind.connect(); err != nil { t.Fatal(err) }
	if l.message != "WireGuard client bind: socket reopened; awaiting authenticated session or traffic" { t.Fatal(l.message) }
	l.message = ""
	callback := nfClientBindSessionLogger(l)
	var peer device.NoisePublicKey
	peer[0] = 42
	callback(peer, device.PeerSessionHandshake)
	if l.message != "" { t.Fatal("premature session confirmation") }
	callback(peer, device.PeerSessionEstablished)
	if l.message != "WireGuard client bind: authenticated session established" { t.Fatal(l.message) }
	callback(peer, device.PeerSessionExpired)
	if l.message != "WireGuard client bind: authenticated session expired" { t.Fatal(l.message) }
}
