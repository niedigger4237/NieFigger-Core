package masque

import (
	"crypto/elliptic"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/option"
)

func TestHD5EmbeddedOnly(t *testing.T) {
	if hdvpn.Enabled {
		t.Skip("host guard")
	}
	priv, pub := testStaticKeys(t, elliptic.P256())
	o := option.MASQUEOutboundOptions{
		Address: "192.0.2.1", Port: 443, NFManagedClient: true,
		Credentials:       &option.MASQUEStaticCredentials{PrivateKey: priv, PublicKey: pub, IPv4: "192.0.2.2/32"},
		NFMasqueHandshake: &option.NFMasqueHandshake{Helper: "bootstrap", H2Address: "192.0.2.3", H2Port: 443},
	}
	_, err := NewOutbound(t.Context(), nil, nil, "primary", o)
	if err == nil || !strings.Contains(err.Error(), "HD5 requires embedded VPN") {
		t.Fatal("HD5 escaped VPN guard", err)
	}
}
