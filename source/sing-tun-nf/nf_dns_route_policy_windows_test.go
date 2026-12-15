package tun

import (
	"net/netip"
	"testing"
)

func TestNFWindowsDNSRoutePolicy(t *testing.T) {
	for _, fixture := range []struct {
		name, gateway, local, split, host, multicast, linklocal, loopback string
	}{
		{"IPv4","192.0.2.1","192.0.2.0/24","0.0.0.0/1","198.51.100.7/32","224.0.0.0/4","169.254.0.0/16","127.0.0.0/8"},
		{"IPv6","fe80::1","2001:db8:1::/64","::/1","2001:db8:2::7/128","ff00::/8","fe80::/64","::1/128"},
	} {
		t.Run(fixture.name,func(t *testing.T){
			gateway:=netip.MustParseAddr(fixture.gateway)
			local:=netip.MustParsePrefix(fixture.local)
			path:=&NFWindowsDNSUnderlay{Index:7,LUID:42,Gateway:gateway,Prefixes:[]netip.Prefix{local}}
			zero:=netip.IPv6Unspecified()
			if gateway.Is4(){zero=netip.IPv4Unspecified()}
			row:=func(prefix string, hop netip.Addr, index uint32,luid uint64)nfWindowsDNSPolicyRoute{
				return nfWindowsDNSPolicyRoute{prefix:netip.MustParsePrefix(prefix),nextHop:hop,index:index,luid:luid}
			}
			for _,tc:=range []struct{name string;row nfWindowsDNSPolicyRoute;path *NFWindowsDNSUnderlay;want bool}{
				{"on-link",row(fixture.local,zero,7,42),path,true},
				{"same-gateway-specific",row(fixture.host,gateway,7,42),path,true},
				{"foreign-split-default",row(fixture.split,zero,8,43),path,false},
				{"foreign-host-route",row(fixture.host,gateway,8,43),path,false},
				{"foreign-on-link-private",row(fixture.local,zero,8,43),path,false},
				{"wrong-LUID",row(fixture.host,gateway,7,43),path,false},
				{"wrong-index",row(fixture.host,gateway,8,42),path,false},
				{"other-gateway",row(fixture.host,local.Addr().Next().Next(),7,42),path,false},
				{"unverified-on-link",row(fixture.host,zero,7,42),path,false},
				{"no-underlay",row(fixture.host,gateway,7,42),nil,false},
				{"multicast",row(fixture.multicast,zero,8,43),path,true},
				{"link-local",row(fixture.linklocal,zero,8,43),path,true},
				{"loopback",row(fixture.loopback,zero,1,1),nil,true},
			}{
				t.Run(tc.name,func(t *testing.T){
					if got:=nfWindowsDNSAdmitPolicyRoute(tc.row,tc.path);got!=tc.want{
						t.Fatalf("route admission=%v want %v",got,tc.want)
					}
				})
			}
			t.Log("PASS alternate route and split-default policy checks")
		})
	}
}
