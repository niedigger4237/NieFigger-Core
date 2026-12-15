package masque

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func testStaticKeys(t *testing.T, curve elliptic.Curve) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil { t.Fatal(err) }
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil { t.Fatal(err) }
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil { t.Fatal(err) }
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub)
}

func TestNFMasqueStaticImport(t *testing.T) {
	priv, _ := testStaticKeys(t, elliptic.P256())
	_, pub := testStaticKeys(t, elliptic.P256())
	for _, h2 := range []bool{false, true} {
		for _, tc := range []struct { v4, v6 string; count int }{
			{"192.0.2.2/32", "", 1},
			{"", "2001:db8::2/128", 1},
			{"192.0.2.2", "2001:db8::2", 2},
		} {
			options := option.MASQUEOutboundOptions{Address:"192.0.2.1", Port:443, UseHTTP2:h2,
				Credentials:&option.MASQUEStaticCredentials{PrivateKey:priv, PublicKey:pub, IPv4:tc.v4, IPv6:tc.v6}}
			config, err := staticConfig(options)
			if err != nil { t.Fatal(err) }
			// Nil context is deliberate: touching the service registry/API path is a bug.
			out := &Outbound{static:config, options:options}
			got, err := out.loadConfig(nil)
			if err != nil || got != config { t.Fatal("static configuration not selected", err) }
			if _, err := out.createConfig(nil); err == nil { t.Fatal("static re-enrollment allowed") }
			if got.PrivateKey != priv || got.ID != "" || got.AccessToken != "" { t.Fatal("unexpected registration data") }
			key, err := got.GetEcPrivateKey()
			if err != nil { t.Fatal(err) }
			der, err := x509.MarshalECPrivateKey(key)
			if err != nil || base64.StdEncoding.EncodeToString(der) != priv { t.Fatal("private key changed") }
			peer, err := got.GetEcEndpointPublicKey()
			if err != nil { t.Fatal(err) }
			peerDER, err := x509.MarshalPKIXPublicKey(peer)
			if err != nil || base64.StdEncoding.EncodeToString(peerDER) != pub { t.Fatal("peer key changed") }
			prefixes, err := got.interfacePrefixes()
			if err != nil || len(prefixes) != tc.count { t.Fatal("wrong interface prefixes", err) }
		}
	}
}

func TestNFMasqueStaticRejectInvalid(t *testing.T) {
	priv, pub := testStaticKeys(t, elliptic.P256())
	wrongPriv, wrongPub := testStaticKeys(t, elliptic.P384())
	base := option.MASQUEOutboundOptions{Address:"192.0.2.1", Port:443,
		Credentials:&option.MASQUEStaticCredentials{PrivateKey:priv, PublicKey:pub, IPv4:"192.0.2.2"}}
	for name, mutate := range map[string]func(*option.MASQUEOutboundOptions){
		"missing private":func(o *option.MASQUEOutboundOptions){o.Credentials.PrivateKey=""},
		"bad private":func(o *option.MASQUEOutboundOptions){o.Credentials.PrivateKey="SECRET-INVALID"},
		"wrong private curve":func(o *option.MASQUEOutboundOptions){o.Credentials.PrivateKey=wrongPriv},
		"wrong public curve":func(o *option.MASQUEOutboundOptions){o.Credentials.PublicKey=wrongPub},
		"invalid peer":func(o *option.MASQUEOutboundOptions){o.Credentials.PublicKey="AAAA"},
		"noncanonical":func(o *option.MASQUEOutboundOptions){o.Credentials.PrivateKey=priv+"\n"},
		"invalid family":func(o *option.MASQUEOutboundOptions){o.Credentials.IPv4="2001:db8::2"},
		"invalid prefix":func(o *option.MASQUEOutboundOptions){o.Credentials.IPv4="192.0.2.2/24"},
		"mapped":func(o *option.MASQUEOutboundOptions){o.Credentials.IPv6="::ffff:192.0.2.2"},
		"no address":func(o *option.MASQUEOutboundOptions){o.Credentials.IPv4=""},
		"invalid endpoint":func(o *option.MASQUEOutboundOptions){o.Address="example.invalid"},
		"missing port":func(o *option.MASQUEOutboundOptions){o.Port=0},
		"profile":func(o *option.MASQUEOutboundOptions){o.Profile.ID="existing-device"},
		"insecure":func(o *option.MASQUEOutboundOptions){o.TLS=&option.MASQUEOutboundTLSOptions{Insecure:true}},
		"l4":func(o *option.MASQUEOutboundOptions){o.UseL4Proxy=true},
		"system":func(o *option.MASQUEOutboundOptions){o.System=true},
	} {
		t.Run(name,func(t *testing.T){
			o:=base
			credentials:=*base.Credentials
			o.Credentials=&credentials
			mutate(&o)
			got,err:=staticConfig(o)
			if err==nil || got!=nil { t.Fatal("invalid static credentials accepted") }
			for _,secret:=range []string{priv,pub,wrongPriv,"SECRET-INVALID"} {
				if strings.Contains(err.Error(),secret){t.Fatal("secret in validation error")}
			}
		})
	}
	legacy,err:=staticConfig(option.MASQUEOutboundOptions{})
	if err!=nil || !reflect.DeepEqual(legacy,(*Config)(nil)) {t.Fatal("legacy profile path changed")}
	out:=&Outbound{options:base}
	if _,err=out.loadConfig(nil);err==nil{t.Fatal("invalid static state fell through to registration")}
}
