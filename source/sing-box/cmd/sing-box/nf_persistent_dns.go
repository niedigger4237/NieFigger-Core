package main

import "github.com/sagernet/sing-box/option"

// Explicit opt-in: legacy cache_file and configurations without DNS
// persistence must not launch the ROOT cache observer.
func rootPersistentDNSRequested(options option.Options) bool {
	return options.DNS != nil && options.DNS.NFRootPersistentDNS &&
		!options.DNS.DisableCache && !options.DNS.DisableExpire &&
		options.Experimental != nil && options.Experimental.CacheFile != nil &&
		options.Experimental.CacheFile.Enabled && options.Experimental.CacheFile.StoreDNS
}
