package main

import (
	"testing"
	"strings"

	"github.com/sagernet/sing-box/option"
)

func TestNFRootPersistentDNSObserverAdmission(t *testing.T) {
	options := option.Options{
		DNS: &option.DNSOptions{},
		Experimental: &option.ExperimentalOptions{
			CacheFile: &option.CacheFileOptions{Enabled: true, StoreDNS: true},
		},
	}
	if rootPersistentDNSRequested(options) {
		t.Fatal("legacy cache started observer")
	}
	options.DNS.NFRootPersistentDNS = true
	if !rootPersistentDNSRequested(options) {
		t.Fatal("explicit scope without system DNS rejected")
	}
	options.DNS.DisableExpire = true
	if rootPersistentDNSRequested(options) {
		t.Fatal("nonexpiring cache started observer")
	}
	options.DNS.DisableExpire = false
	options.DNS.DisableCache = true
	if rootPersistentDNSRequested(options) {
		t.Fatal("disabled cache started observer")
	}
	options.DNS.DisableCache = false
	options.Experimental.CacheFile.StoreDNS = false
	if rootPersistentDNSRequested(options) {
		t.Fatal("cache without DNS persistence started observer")
	}
}

func TestNFRootPersistentDNSConfigScope(t *testing.T) {
	options := option.Options{
		RawMessage: []byte(`{"dns":{"nf_root_persistent_dns":true}}`),
		DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			DNSClientOptions: option.DNSClientOptions{NFRootPersistentDNS: true},
		}},
		Experimental: &option.ExperimentalOptions{
			CacheFile: &option.CacheFileOptions{Enabled: true, StoreDNS: true},
		},
	}
	first := rootPersistentDNSConfigScope(options)
	if len(first) != 64 || rootPersistentDNSConfigScope(options) != first {
		t.Fatal("static config did not produce a stable scope")
	}
	options.RawMessage = []byte(`{"dns":{"nf_root_persistent_dns":true,"final":"remote"}}`)
	second := rootPersistentDNSConfigScope(options)
	if len(second) != 64 || first == second {
		t.Fatal("changed configuration shared previous scope")
	}
	physical := strings.Repeat("a", 64)
	if rootPersistentDNSCombinedScope(first, physical) == rootPersistentDNSCombinedScope(second, physical) ||
		rootPersistentDNSCombinedScope(first, physical) == rootPersistentDNSCombinedScope(first, strings.Repeat("b", 64)) ||
		rootPersistentDNSCombinedScope(first, "") != "" {
		t.Fatal("combined scope did not isolate configuration and network")
	}
	for _, kind := range []string{"remote", "unknown"} {
		options.Route = &option.RouteOptions{RuleSet: []option.RuleSet{{Type: kind}}}
		if rootPersistentDNSConfigScope(options) != "" {
			t.Fatalf("mutable or unknown rule-set %q admitted", kind)
		}
	}
	options.Route = &option.RouteOptions{RuleSet: []option.RuleSet{{Type: "local", Tag: []string{"geo"}}}}
	localConfig := rootPersistentDNSConfigScope(options)
	if localConfig == "" || rootPersistentDNSRuleScope(options, localConfig).Scope() != "" {
		t.Fatal("local rule-set must await the actual loader")
	}
	options.Route = &option.RouteOptions{RuleSet: []option.RuleSet{{Type: "inline"}}}
	if rootPersistentDNSConfigScope(options) == "" {
		t.Fatal("inline rule-set rejected")
	}
	options.Outbounds = []option.Outbound{{Type: "selector"}}
	if rootPersistentDNSConfigScope(options) != "" {
		t.Fatal("dynamic egress admitted")
	}
	options.Outbounds = nil
	options.RawMessage = nil
	if rootPersistentDNSConfigScope(options) != "" {
		t.Fatal("missing effective config admitted")
	}
}

func TestNFRootPersistentDNSConfigScopeFlowToken(t *testing.T) {
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	base := `{"inbounds":[{"type":"socks","tag":"socks-in","listen":"127.0.0.1","listen_port":10808,"users":[{"username":"__asterisk_flow_v1","password":"TOKEN"}]}],"dns":{"nf_root_persistent_dns":true},"outbounds":[{"type":"vless","uuid":"other"}]}`
	withToken := func(raw, token string) []byte { return []byte(strings.ReplaceAll(raw, "TOKEN", token)) }
	options := option.Options{DNS: &option.DNSOptions{}, Experimental: &option.ExperimentalOptions{
		CacheFile: &option.CacheFileOptions{Enabled: true, StoreDNS: true},
	}}
	options.DNS.NFRootPersistentDNS = true
	scope := func(raw []byte) string { options.RawMessage = raw; return rootPersistentDNSConfigScope(options) }
	first, second := scope(withToken(base, a)), scope(withToken(base, b))
	if len(first) != 64 || first != second {
		t.Fatal("managed flow token invalidated DNS scope")
	}
	for _, changed := range []string{
		strings.Replace(base, "10808", "10809", 1),
		strings.Replace(base, "other", "different", 1),
		strings.Replace(base, "127.0.0.1", "0.0.0.0", 1),
		strings.Replace(base, "__asterisk_flow_v1", "ordinary", 1),
	} {
		if scope(withToken(changed, a)) == first { t.Fatal("non-token configuration change lost") }
	}
	// An escaped password must not cause a matching literal elsewhere to be removed.
	escaped := strings.Replace(string(withToken(base, a)), `"password":"`+a+`"`, `"password":"\u0061`+a[1:]+`"`, 1)
	escaped = strings.Replace(escaped, `"other"`, `"`+a+`"`, 1)
	if string(rootPersistentDNSConfigBytes([]byte(escaped))) != escaped {
		t.Fatal("escaped token caused an unrelated field to be normalized")
	}
	for _, ambiguous := range []string{
		strings.Replace(base, "other", "TOKEN", 1),
		strings.Replace(base, "__asterisk_flow_v1", "ordinary", 1),
		strings.Replace(base, "127.0.0.1", "0.0.0.0", 1),
	} {
		if scope(withToken(ambiguous, a)) == scope(withToken(ambiguous, b)) {
			t.Fatal("ambiguous or non-managed credential excluded")
		}
	}
}
