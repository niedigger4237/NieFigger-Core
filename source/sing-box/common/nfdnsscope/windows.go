package nfdnsscope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// WindowsConfigRuleScope is a candidate for an explicitly opted-in caller
// using the effective parsed, merged configuration. It does not start an
// observer, enable cache storage or validate a Windows physical network.
// The initial narrow admission excludes dynamic egress and API state.
// Additional external dependency/route policy audit is required before use.
func WindowsConfigRuleScope(options option.Options) *RuleScope {
	if options.DNS == nil || options.DNS.DisableCache || options.DNS.DisableExpire ||
		options.DNS.NFRootPersistentDNS || options.Experimental == nil ||
		options.Experimental.CacheFile == nil || !options.Experimental.CacheFile.Enabled ||
		!options.Experimental.CacheFile.StoreDNS || options.Experimental.ClashAPI != nil ||
		len(options.RawMessage) == 0 || !json.Valid(options.RawMessage) ||
		len(options.Providers) != 0 || len(options.NetworkNamespaces) != 0 ||
		len(options.CertificateProviders) != 0 || len(options.Services) != 0 ||
		options.Certificate != nil || len(options.HTTPClients) != 0 ||
		len(options.Endpoints) != 0 {
		return nil
	}
	cache := options.Experimental.CacheFile
	if cache.StoreFakeIP || cache.StoreRDRC || cache.StoreWARPConfig ||
		cache.StoreMASQUEConfig || cache.StoreSubscriptions {
		return nil
	}
	// Begin with direct egress only. Static proxy/endpoint variants must
	// undergo their own external credential and dependency audit.
	for _, outbound := range options.Outbounds {
		if outbound.Type != "direct" {
			return nil
		}
	}
	var tags []string
	if options.Route != nil {
		for _, ruleSet := range options.Route.RuleSet {
			switch ruleSet.Type {
			case "", C.RuleSetTypeInline:
			case C.RuleSetTypeLocal:
				tags = append(tags, ruleSet.Tag...)
			default:
				return nil
			}
		}
	}
	// Hash all effective bytes; unlike Android, Windows does not strip
	// any managed-loopback credential from this digest.
	h := sha256.New()
	h.Write([]byte("nf-windows-dns-config-v1\x00"))
	h.Write(options.RawMessage)
	return NewRuleScope(hex.EncodeToString(h.Sum(nil)), tags)
}

func validWindowsScopeHex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, ch := range value {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return false
		}
	}
	return true
}

// WindowsCombinedScope requires two complete validated candidates; never
// derive a persistent key from a generation counter or partial snapshot.
func WindowsCombinedScope(configScope, physicalScope string) string {
	if !validWindowsScopeHex(configScope) || !validWindowsScopeHex(physicalScope) {
		return ""
	}
	sum := sha256.Sum256([]byte("nf-windows-dns-runtime-v1\x00" + configScope + physicalScope))
	return hex.EncodeToString(sum[:])
}

// WindowsContext combines the actual loaded-rule scope and a live physical
// candidate. Unknown or invalidated components yield no usable context.
func WindowsContext(rules *RuleScope, physical func() (uint64, string)) (uint64, string) {
	if rules == nil || physical == nil {
		return 0, ""
	}
	generation, fingerprint := physical()
	if generation == 0 {
		return 0, ""
	}
	combined := WindowsCombinedScope(rules.Scope(), fingerprint)
	if combined == "" {
		return 0, ""
	}
	return generation, combined
}
