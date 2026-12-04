package main

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/sagernet/sing-box/common/nfdnsscope"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// Explicit opt-in: legacy cache_file and configurations without DNS
// persistence must not launch the ROOT cache observer.
func rootPersistentDNSRequested(options option.Options) bool {
	return options.DNS != nil && options.DNS.NFRootPersistentDNS &&
		!options.DNS.DisableCache && !options.DNS.DisableExpire &&
		options.Experimental != nil && options.Experimental.CacheFile != nil &&
		options.Experimental.CacheFile.Enabled && options.Experimental.CacheFile.StoreDNS
}

// The effective merged configuration is available for every CLI start,
// including SIGHUP and supervisor restarts. No app process is required.
// Local rule-set content is admitted separately by the actual loader.
func rootPersistentDNSConfigScope(options option.Options) string {
	if !rootPersistentDNSRequested(options) || len(options.RawMessage) == 0 ||
		len(options.Providers) != 0 || len(options.NetworkNamespaces) != 0 ||
		len(options.CertificateProviders) != 0 || len(options.Services) != 0 {
		return ""
	}
	for _, outbound := range options.Outbounds {
		if !rootPersistentDNSStaticEgress(outbound.Type) {
			return ""
		}
	}
	for _, endpoint := range options.Endpoints {
		if !rootPersistentDNSStaticEgress(endpoint.Type) {
			return ""
		}
	}
	if options.Route != nil {
		for _, ruleSet := range options.Route.RuleSet {
			if ruleSet.Type != "" && ruleSet.Type != C.RuleSetTypeInline && ruleSet.Type != C.RuleSetTypeLocal {
				return ""
			}
		}
	}
	digest := sha256.New()
	digest.Write([]byte("nf-root-dns-config-v1\x00"))
	digest.Write(options.RawMessage)
	return hex.EncodeToString(digest.Sum(nil))
}

func rootPersistentDNSStaticEgress(kind string) bool {
	switch kind {
	case "direct", "socks", "http", "vless", "vmess", "trojan", "shadowsocks",
		"shadowtls", "hysteria", "hysteria2", "tuic", "wireguard", "ssh", "anytls":
		return true
	default:
		return false
	}
}

func rootPersistentDNSCombinedScope(configScope, physicalScope string) string {
	if len(configScope) != 64 || len(physicalScope) != 64 {
		return ""
	}
	digest := sha256.Sum256([]byte("nf-root-dns-runtime-v1\x00" + configScope + physicalScope))
	return hex.EncodeToString(digest[:])
}

func rootPersistentDNSRuleScope(options option.Options, configScope string) *nfdnsscope.RuleScope {
	var tags []string
	if options.Route != nil {
		for _, ruleSet := range options.Route.RuleSet {
			if ruleSet.Type == C.RuleSetTypeLocal {
				tags = append(tags, ruleSet.Tag...)
			}
		}
	}
	return nfdnsscope.NewRuleScope(configScope, tags)
}
