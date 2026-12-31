package masque

import (
	"crypto/elliptic"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/option"
)

type hd531Platform struct {
	hdvpn.Platform
	generation int64
}

func (p *hd531Platform) HandshakeNetworkGeneration() int64 { return p.generation }

func TestHD531Generation(t *testing.T) {
	d := &hd5VPN{}
	if d.HandshakeNetworkGeneration() != 0 {
		t.Fatal("missing VPN owner")
	}
	p := &hd531Platform{generation: 3}
	d.platform = p
	if d.HandshakeNetworkGeneration() != 3 {
		t.Fatal("missing current epoch")
	}
	p.generation = 0
	if d.HandshakeNetworkGeneration() != 0 {
		t.Fatal("retained invalid owner")
	}
}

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
