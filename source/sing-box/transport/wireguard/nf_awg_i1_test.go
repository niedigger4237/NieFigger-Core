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
		{"quic", "", "", ""}, {"quic", "example.com", "curl", ""}, {"quic", "example.com", "chrome-full", ""}, {"sip", "", "", ""}, {"sip", "x\r\ny", "", ""}, {"sip", "example.com", "firefox", ""},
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

func TestNFAWGSIPAndBrowserAdmission(t *testing.T) {
	for _, browser := range []string{"chrome", "Firefox"} {
		if cps, err := nfAWGI1("quic", "example.com", browser, ""); err != nil || cps != "" {
			t.Fatalf("browser admission failed: %v", err)
		}
	}
	for _, domain := range []string{"example.com.", strings.Repeat("a",63)+"."+strings.Repeat("b",63)+"."+strings.Repeat("c",63)+"."+strings.Repeat("d",61)} {
		cps, err := nfAWGI1("sip", domain, "", "")
		if err != nil { t.Fatal(err) }
		var packet strings.Builder
		for _, token := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(cps,"<"),">"),"><") {
			if strings.HasPrefix(token,"b 0x") {
				b,err:=hex.DecodeString(strings.TrimPrefix(token,"b 0x"))
				if err!=nil {t.Fatal(err)}
				packet.Write(b)
			} else {
				switch token {
				case "rc 16": packet.WriteString(strings.Repeat("A",16))
				case "rc 12": packet.WriteString(strings.Repeat("B",12))
				case "rc 24": packet.WriteString(strings.Repeat("C",24))
				default: t.Fatalf("unexpected CPS tag %s",token)
				}
			}
		}
		message:=packet.String()
		if !strings.HasPrefix(message,"INVITE sip:service@"+strings.TrimSuffix(domain,".")+" SIP/2.0\r\n") ||
			!strings.Contains(message,";branch=z9hG4bK"+strings.Repeat("A",16)) ||
			!strings.HasSuffix(message,"Content-Length: 0\r\n\r\n") || len(message)>1200 {
			t.Fatal("invalid SIP request or size")
		}
	}
}
