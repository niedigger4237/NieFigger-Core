package tun

import (
	"net/netip"
	"syscall"
	"testing"
	"unsafe"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

func TestNFWindowsDNSRoutePolicyAuxiliaryDNS(t *testing.T) {
	server := func(ip string, zone uint32) *windows.IpAdapterDnsServerAdapter {
		raw := new(syscall.RawSockaddrAny)
		v6 := (*syscall.RawSockaddrInet6)(unsafe.Pointer(raw))
		v6.Family = windows.AF_INET6
		v6.Addr = netip.MustParseAddr(ip).As16()
		v6.Scope_id = zone
		return &windows.IpAdapterDnsServerAdapter{Address: windows.SocketAddress{Sockaddr: raw, SockaddrLength: int32(unsafe.Sizeof(*v6))}}
	}
	defaults := func() *windows.IpAdapterDnsServerAdapter {
		head := server("fec0:0:0:ffff::1", 1)
		head.Next = server("fec0:0:0:ffff::2", 1)
		head.Next.Next = server("fec0:0:0:ffff::3", 1)
		return head
	}
	if _, ok := nfWindowsDNSAddressForAdapter(defaults().Address, 10); ok {
		t.Fatal("normal interface zone check must remain strict")
	}
	if !nfWindowsDNSAuxiliaryDefaults(defaults()) || !nfWindowsDNSAuxiliaryDefaults(nil) {
		t.Fatal("expected legacy site defaults or an empty list")
	}
	path := &NFWindowsDNSUnderlay{LUID: 7}
	aux := &winipcfg.IPAdapterAddresses{IfType: winipcfg.IfTypeEthernetCSMACD, OperStatus: winipcfg.IfOperStatusUp, LUID: 8, FirstDNSServerAddress: defaults()}
	adapters := []*winipcfg.IPAdapterAddresses{aux}
	if !nfWindowsDNSSingleResolverPath(adapters, path, nil) {
		t.Fatal("vEthernet defaults rejected")
	}
	if nfWindowsDNSSingleResolverPath(adapters, path, &NFWindowsDNSUnderlay{LUID: 9}) {
		t.Fatal("different default interfaces admitted")
	}
	aux.FirstDNSServerAddress = server("fd00::53", 0)
	if nfWindowsDNSSingleResolverPath(adapters, path, nil) {
		t.Fatal("split DNS admitted")
	}
	aux.FirstDNSServerAddress = nil
	aux.IfType = winipcfg.IfTypePPP
	if nfWindowsDNSSingleResolverPath(adapters, path, nil) {
		t.Fatal("VPN admitted")
	}
	for name, change := range map[string]func(*windows.IpAdapterDnsServerAdapter){
		"partial":          func(d *windows.IpAdapterDnsServerAdapter) { d.Next = nil },
		"duplicate":        func(d *windows.IpAdapterDnsServerAdapter) { d.Address = d.Next.Address },
		"invalid":          func(d *windows.IpAdapterDnsServerAdapter) { d.Address = windows.SocketAddress{} },
		"truncated":        func(d *windows.IpAdapterDnsServerAdapter) { d.Address.SockaddrLength = 1 },
		"other-site-local": func(d *windows.IpAdapterDnsServerAdapter) { d.Address = server("fec0::53", 1).Address },
		"additional":       func(d *windows.IpAdapterDnsServerAdapter) { d.Next.Next.Next = server("fe80::53", 11) },
	} {
		t.Run(name, func(t *testing.T) {
			d := defaults()
			change(d)
			if nfWindowsDNSAuxiliaryDefaults(d) {
				t.Fatal("unexpected auxiliary DNS accepted")
			}
		})
	}
}
