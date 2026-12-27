package tun

import (
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

// Test-only inventory; the runtime watcher does not log names, addresses
// or suffixes for every adapter and never invokes PowerShell.
func TestNFWindowsDNSRoutePolicyNativeInventory(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetCurrentThreadCompartmentId")
	if err := proc.Find(); err != nil {
		t.Fatal(err)
	}
	value, _, _ := proc.Call()
	if value == 0 {
		t.Fatal("current compartment unavailable")
	}
	compartment := uint32(value)
	t.Logf("current-compartment=%d", compartment)
	// Identical flags to production for the actual admission snapshot.
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludeGateways|winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		t.Fatal(err)
	}
	interfaces, err := winipcfg.GetIfTable2Ex(winipcfg.MibIfEntryNormalWithoutStatistics)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range interfaces {
		t.Logf("interface index=%d luid=%d guid=%s network-guid=%s alias=%q description=%q type=%d hardware=%t oper=%d",
			i.InterfaceIndex, i.InterfaceLUID, i.InterfaceGUID.String(), i.NetworkGUID.String(), i.Alias(), i.Description(),
			i.Type, i.InterfaceAndOperStatusFlags&winipcfg.IAOSFHardwareInterface != 0, i.OperStatus)
	}
	for _, a := range adapters {
		t.Logf("adapter index4=%d index6=%d luid=%d adapter-name=%q network-guid=%s friendly=%q description=%q type=%d oper=%d compartment=%d suffix=%q metric4=%d metric6=%d",
			a.IfIndex, a.IPv6IfIndex, a.LUID, a.AdapterName(), a.NetworkGUID.String(), a.FriendlyName(), a.Description(),
			a.IfType, a.OperStatus, a.CompartmentID, a.DNSSuffix(), a.Ipv4Metric, a.Ipv6Metric)
		for s := a.FirstDNSSuffix; s != nil; s = s.Next {
			t.Logf("  luid=%d dns-suffix=%q", a.LUID, s.String())
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip, ok := nfWindowsDNSAddressForAdapter(u.Address, a.IPv6IfIndex)
			t.Logf("  luid=%d unicast=%s prefix-length=%d dad=%d decoded=%t", a.LUID, ip, u.OnLinkPrefixLength, u.DadState, ok)
		}
		for d := a.FirstDNSServerAddress; d != nil; d = d.Next {
			ip, ok := nfWindowsDNSAddressForAdapter(d.Address, a.IPv6IfIndex)
			if !ok && d.Address.Sockaddr != nil {
					raw, err := d.Address.Sockaddr.Sockaddr()
					t.Logf("DNS raw=%+v err=%v ipv6-index=%d", raw, err, a.IPv6IfIndex)
				}
			t.Logf("  luid=%d dns=%s decoded=%t", a.LUID, ip, ok)
		}
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip, ok := nfWindowsDNSAddressForAdapter(g.Address, a.IPv6IfIndex)
			t.Logf("  luid=%d gateway=%s decoded=%t", a.LUID, ip, ok)
		}
	}
	for _, family := range []winipcfg.AddressFamily{windows.AF_INET, windows.AF_INET6} {
		rows, err := winipcfg.GetIPForwardTable2(family)
		if err != nil {
			t.Fatal(err)
		}
		var path *NFWindowsDNSUnderlay
		r, routeErr := nfWindowsDNSRoute(family, nil)
		if routeErr == nil {
			path, routeErr = nfWindowsDNSReadPath(r, family, adapters, compartment)
		}
		t.Logf("family=%d selected=%+v error=%v routes=%d", family, path, routeErr, len(rows))
		for _, row := range rows {
			candidate := nfWindowsDNSPolicyRoute{prefix: row.DestinationPrefix.Prefix(), nextHop: row.NextHop.Addr(), index: row.InterfaceIndex, luid: uint64(row.InterfaceLUID)}
			ifrow, iferr := row.InterfaceLUID.Interface()
			iprow, iperr := row.InterfaceLUID.IPInterface(family)
			t.Logf("route family=%d prefix=%s hop=%s index=%d luid=%d metric=%d protocol=%d origin=%d lifetime=%d",
				family, candidate.prefix, candidate.nextHop, candidate.index, candidate.luid, row.Metric, row.Protocol, row.Origin, row.ValidLifetime)
			if iferr != nil || iperr != nil {
				t.Logf("  interface-read-error=%v ip-interface-read-error=%v", iferr, iperr)
				continue
			}
			identity, admitted, reason := nfWindowsDNSReadAuxiliaryRoute(candidate, row.Protocol, row.Origin, ifrow, adapters, compartment)
			t.Logf("  oper=%d connected=%t disable-default=%t interface-metric=%d local-control=%t selected-policy=%t auxiliary-admitted=%t auxiliary-identity=%q auxiliary-reasons=%q",
				ifrow.OperStatus, iprow.Connected, iprow.DisableDefaultRoutes, iprow.Metric,
				nfWindowsDNSLocalControlRoute(candidate.prefix), nfWindowsDNSAdmitPolicyRoute(candidate, path), admitted, identity, reason)
		}
	}
	t.Log("Native inventory is diagnostic only; positive cache assertions are separate and mandatory.")
}

func TestNFWindowsDNSRoutePolicyAuxiliaryReasons(t *testing.T) {
	row := nfWindowsDNSPolicyRoute{prefix: netip.MustParsePrefix("172.21.0.0/20"), nextHop: netip.IPv4Unspecified(), index: 10, luid: 42}
	ifrow := &winipcfg.MibIfRow2{InterfaceLUID: 42, InterfaceIndex: 10, InterfaceGUID: windows.GUID{Data1: 1}, Type: winipcfg.IfTypeEthernetCSMACD, NetworkGUID: windows.GUID{Data1: 2}}
	adapter := &winipcfg.IPAdapterAddresses{LUID: 42, IfIndex: 11, CompartmentID: 2, IfType: winipcfg.IfTypeEthernetCSMACD, OperStatus: winipcfg.IfOperStatusUp}
	identity, ok, reason := nfWindowsDNSReadAuxiliaryRoute(row, winipcfg.RouteProtocolLocal, winipcfg.RouteOriginManual, ifrow, []*winipcfg.IPAdapterAddresses{adapter}, 1)
	if ok || identity != "" {
		t.Fatal("invalid auxiliary admitted")
	}
	for _, want := range []string{"adapter-index-mismatch", "adapter-compartment-mismatch", "network-guid-mismatch", "no-eligible-ipv4-unicast", "assigned-private-subnet-or-host-not-matched"} {
		if !strings.Contains(reason, want) {
			t.Errorf("missing reason %q in %q", want, reason)
		}
	}
	_, ok, reason = nfWindowsDNSReadAuxiliaryRoute(row, winipcfg.RouteProtocolLocal, winipcfg.RouteOriginManual, ifrow, nil, 1)
	if ok || reason != "adapter-missing" {
		t.Fatalf("missing adapter: admitted=%t reason=%q", ok, reason)
	}
}
