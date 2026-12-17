package wireguard

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestNFAWGI1Vectors(t *testing.T) {
	got, err := nfAWGI1("dns", "example.com.", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// TXID, RD/QDCOUNT/ARCOUNT, QNAME, HTTPS/IN, EDNS 1232, no options.
	want := "<r 2><b 0x01000001000000000001076578616d706c6503636f6d000041000100002904d0000000000000>"
	if got != want {
		t.Fatalf("DNS vector = %s, want %s", got, want)
	}
	got, err = nfAWGI1("STUN", "", "", "")
	if err != nil || got != "<b 0x000100002112a442><r 12>" {
		t.Fatalf("STUN vector = %s, err = %v", got, err)
	}
}

func TestNFAWGI1Admission(t *testing.T) {
	for _, legacy := range []string{"", "<r 64>", "<b 0x1234>"} {
		got, err := nfAWGI1("", "", "", legacy)
		if got != "" || err != nil {
			t.Fatalf("legacy I1 must remain unchanged: %q %v", got, err)
		}
	}
	cases := [][4]string{
		{"dns", "", "", ""}, {"", "example.com", "", ""},
		{"dns", "example.com", "", "<r 64>"},
		{"dns", "example.com", "chrome", ""},
		{"quic", "", "", ""}, {"quic", "example.com", "chrome", ""}, {"sip", "example.com", "", ""},
		{"unknown", "", "", ""}, {"stun", "x\r\ny", "", ""},
		{"dns", "127.0.0.1", "", ""}, {"dns", "a..b", "", ""},
		{"dns", "-x.com", "", ""}, {"dns", "x-.com", "", ""},
		{"dns", strings.Repeat("a", 64)+".com", "", ""},
		{"dns", "a.com\n", "", ""}, {"dns", "a.com..", "", ""},
	}
	for _, c := range cases {
		if got, err := nfAWGI1(c[0], c[1], c[2], c[3]); err == nil || got != "" {
			t.Errorf("invalid profile accepted: %q", c)
		}
	}
}

func TestNFAWGMaxDNSName(t *testing.T) {
	domain := strings.Repeat("a", 63)+"."+strings.Repeat("b", 63)+"."+strings.Repeat("c", 63)+"."+strings.Repeat("d", 61)
	name, err := nfAWGDNSName(domain)
	if err != nil || len(name) != 255 {
		t.Fatalf("max DNS name length %d, %v", len(name), err)
	}
	spec, err := nfAWGI1("dns", domain, "", "")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := hex.DecodeString(strings.TrimSuffix(strings.TrimPrefix(spec, "<r 2><b 0x"), ">"))
	if err != nil || len(payload)+2 != 282 {
		t.Fatalf("DNS packet length %d, %v", len(payload)+2, err)
	}
	if _, err := nfAWGDNSName(domain+"a"); err == nil {
		t.Fatal("accepted overlong domain")
	}
}
