package masque

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/option"
)

// Strictly validate before constructing an outbound, without contacting the
// registration service. Errors deliberately never include supplied secrets.
func staticConfig(options option.MASQUEOutboundOptions) (*Config, error) {
	c := options.Credentials
	if c == nil {
		return nil, nil
	}
	if options.Profile != (option.CloudflareProfile{}) {
		return nil, errors.New("MASQUE credentials and profile are mutually exclusive")
	}
	if options.UseL4Proxy || options.System {
		return nil, errors.New("MASQUE static credentials currently require CONNECT-IP with the user-space stack")
	}
	if options.TLS != nil && options.TLS.Insecure {
		return nil, errors.New("MASQUE static credentials require peer key verification")
	}
	endpoint, err := netip.ParseAddr(options.Address)
	if err != nil || !validStaticAddress(endpoint) || options.Port == 0 {
		return nil, errors.New("MASQUE credentials require an explicit IP endpoint and port")
	}
	privateDER, err := decodeStaticKey(c.PrivateKey)
	if err != nil {
		return nil, errors.New("invalid MASQUE private key encoding")
	}
	defer clear(privateDER)
	private, err := x509.ParseECPrivateKey(privateDER)
	if err != nil || private.Curve != elliptic.P256() {
		return nil, errors.New("invalid MASQUE P-256 SEC1 private key")
	}
	publicDER, err := decodeStaticKey(c.PublicKey)
	if err != nil {
		return nil, errors.New("invalid MASQUE peer public key encoding")
	}
	public, err := x509.ParsePKIXPublicKey(publicDER)
	if err != nil {
		return nil, errors.New("invalid MASQUE SPKI peer public key")
	}
	peer, ok := public.(*ecdsa.PublicKey)
	if !ok || peer.Curve != elliptic.P256() {
		return nil, errors.New("MASQUE peer public key must be P-256")
	}
	v4, err := staticInterfaceAddress(c.IPv4, true)
	if err != nil {
		return nil, err
	}
	v6, err := staticInterfaceAddress(c.IPv6, false)
	if err != nil {
		return nil, err
	}
	if v4 == "" && v6 == "" {
		return nil, errors.New("MASQUE credentials require at least one interface address")
	}
	return &Config{
		PrivateKey: c.PrivateKey,
		EndpointPubKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})),
		IPv4: v4,
		IPv6: v6,
	}, nil
}

func validStaticAddress(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !a.Is4In6() && a.IsGlobalUnicast()
}

func decodeStaticKey(value string) ([]byte, error) {
	if len(value) == 0 || len(value) > 2048 {
		return nil, errors.New("invalid key length")
	}
	der, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(der) != value {
		clear(der)
		return nil, errors.New("invalid base64 key")
	}
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(der, &raw)
	if err != nil || len(rest) != 0 || raw.Tag != asn1.TagSequence || raw.Class != asn1.ClassUniversal {
		clear(der)
		return nil, errors.New("invalid DER key")
	}
	return der, nil
}

func staticInterfaceAddress(value string, ipv4 bool) (string, error) {
	if value == "" {
		return "", nil
	}
	var address netip.Addr
	var err error
	if strings.Contains(value, "/") {
		var prefix netip.Prefix
		prefix, err = netip.ParsePrefix(value)
		if err == nil {
			address = prefix.Addr()
			bits := 128
			if ipv4 {
				bits = 32
			}
			if prefix.Bits() != bits {
				err = errors.New("invalid host prefix")
			}
		}
	} else {
		address, err = netip.ParseAddr(value)
	}
	if err != nil || !validStaticAddress(address) || address.Is4() != ipv4 {
		return "", errors.New("invalid MASQUE interface address or prefix")
	}
	return address.String(), nil
}

// The legacy registration path and static import both accept single-family
// accounts. Never MustParse untrusted API or imported address data.
func (c *Config) interfacePrefixes() ([]netip.Prefix, error) {
	v4, err := staticInterfaceAddress(c.IPv4, true)
	if err != nil {
		return nil, err
	}
	v6, err := staticInterfaceAddress(c.IPv6, false)
	if err != nil {
		return nil, err
	}
	var prefixes []netip.Prefix
	if v4 != "" {
		a, _ := netip.ParseAddr(v4)
		prefixes = append(prefixes, netip.PrefixFrom(a, 32))
	}
	if v6 != "" {
		a, _ := netip.ParseAddr(v6)
		prefixes = append(prefixes, netip.PrefixFrom(a, 128))
	}
	if len(prefixes) == 0 {
		return nil, errors.New("MASQUE account has no interface addresses")
	}
	return prefixes, nil
}
