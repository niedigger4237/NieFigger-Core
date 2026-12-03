package tun

import "github.com/sagernet/sing-tun"

// Android auto_redirect uses iptables, not nftables route IP sets.
// Apply the startup SRS snapshot to native TUN routing, while leaving
// platform-owned TUN and non-Android auto_redirect behavior unchanged.
func (t *Inbound) nfStartupTunOptions(android bool) tun.Options {
	tunOptions := t.tunOptions
	if !t.usePlatformInterface && (t.autoRedirect == nil || android) {
		for _, ipSet := range t.routeAddressSet {
			for _, prefix := range ipSet.Prefixes() {
				if prefix.Addr().Is4() {
					tunOptions.Inet4RouteAddress = append(tunOptions.Inet4RouteAddress, prefix)
				} else {
					tunOptions.Inet6RouteAddress = append(tunOptions.Inet6RouteAddress, prefix)
				}
			}
		}
		for _, ipSet := range t.routeExcludeAddressSet {
			for _, prefix := range ipSet.Prefixes() {
				if prefix.Addr().Is4() {
					tunOptions.Inet4RouteExcludeAddress = append(tunOptions.Inet4RouteExcludeAddress, prefix)
				} else {
					tunOptions.Inet6RouteExcludeAddress = append(tunOptions.Inet6RouteExcludeAddress, prefix)
				}
			}
		}
	}
	return tunOptions
}
