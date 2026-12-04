package manageddns

import "testing"

func nfTestPhysicalNetwork() physicalNetworkIdentity {
	return physicalNetworkIdentity{
		BootID: "12345678-1234-1234-1234-123456789abc",
		Handle: 0x1234,
		Interface: "wlan0",
		DNSServers: []string{"192.0.2.53", "2001:db8::53"},
	}
}

func TestNFPhysicalNetworkFingerprintStableAndIsolated(t *testing.T) {
	base := nfTestPhysicalNetwork()
	want, ok := fingerprintPhysicalNetwork(base)
	if !ok || len(want) != 64 {
		t.Fatal("valid network rejected")
	}
	again, ok := fingerprintPhysicalNetwork(nfTestPhysicalNetwork())
	if !ok || again != want {
		t.Fatal("same network did not reproduce its identity")
	}
	for name, change := range map[string]func(*physicalNetworkIdentity){
		"boot": func(v *physicalNetworkIdentity) { v.BootID = "12345678-1234-1234-1234-123456789abd" },
		"handle": func(v *physicalNetworkIdentity) { v.Handle++ },
		"interface": func(v *physicalNetworkIdentity) { v.Interface = "rmnet_data0" },
		"DNS": func(v *physicalNetworkIdentity) { v.DNSServers[0] = "192.0.2.54" },
		"DNS order": func(v *physicalNetworkIdentity) { v.DNSServers[0], v.DNSServers[1] = v.DNSServers[1], v.DNSServers[0] },
		"private DNS active": func(v *physicalNetworkIdentity) { v.PrivateDNSActive = true },
		"private DNS name": func(v *physicalNetworkIdentity) { v.PrivateDNSName = "dns.example.test" },
	} {
		t.Run(name, func(t *testing.T) {
			v := nfTestPhysicalNetwork()
			change(&v)
			got, ok := fingerprintPhysicalNetwork(v)
			if !ok || got == want {
				t.Fatal("changed network shared old namespace")
			}
		})
	}
}

func TestNFPhysicalNetworkFingerprintRejectsIncompleteIdentity(t *testing.T) {
	for name, change := range map[string]func(*physicalNetworkIdentity){
		"no boot": func(v *physicalNetworkIdentity) { v.BootID = "" },
		"zero boot": func(v *physicalNetworkIdentity) { v.BootID = "00000000-0000-0000-0000-000000000000" },
		"no handle": func(v *physicalNetworkIdentity) { v.Handle = 0 },
		"no interface": func(v *physicalNetworkIdentity) { v.Interface = "" },
		"no DNS": func(v *physicalNetworkIdentity) { v.DNSServers = nil },
		"invalid DNS": func(v *physicalNetworkIdentity) { v.DNSServers = []string{"127.0.0.1"} },
		"wrong zone": func(v *physicalNetworkIdentity) { v.DNSServers = []string{"fe80::1%wlan1"} },
		"invalid private DNS": func(v *physicalNetworkIdentity) { v.PrivateDNSName = "bad name" },
	} {
		t.Run(name, func(t *testing.T) {
			v := nfTestPhysicalNetwork()
			change(&v)
			if got, ok := fingerprintPhysicalNetwork(v); ok || got != "" {
				t.Fatal("incomplete network admitted")
			}
		})
	}
}

func TestNFPhysicalNetworkFingerprintNormalizesAddresses(t *testing.T) {
	a, b := nfTestPhysicalNetwork(), nfTestPhysicalNetwork()
	a.DNSServers = []string{"::ffff:192.0.2.53", "fe80:0:0:0:0:0:0:1"}
	b.DNSServers = []string{"192.0.2.53", "fe80::1%wlan0"}
	a.PrivateDNSName, b.PrivateDNSName = "DNS.EXAMPLE.TEST", "dns.example.test"
	first, ok := fingerprintPhysicalNetwork(a)
	second, ok2 := fingerprintPhysicalNetwork(b)
	if !ok || !ok2 || first != second {
		t.Fatal("equivalent network address forms differed")
	}
}
