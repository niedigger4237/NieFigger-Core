package nfdnsscope

import (
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

func nfWindowsScopeConfig(raw string) option.Options {
	return option.Options{
		RawMessage: []byte(raw),
		DNS: &option.DNSOptions{},
		Experimental: &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{Enabled:true, StoreDNS:true}},
	}
}

func TestNFWindowsConfigScopeIsolation(t *testing.T) {
	first := nfWindowsScopeConfig("{\"dns\":{\"final\":\"a\"}}")
	second := nfWindowsScopeConfig("{\"dns\":{\"final\":\"b\"}}")
	a, b := WindowsConfigRuleScope(first), WindowsConfigRuleScope(second)
	if a == nil || b == nil || a.Scope() == "" || a.Scope() == b.Scope() {
		t.Fatal("changed config did not isolate disk scope")
	}
	if a.Scope() != WindowsConfigRuleScope(first).Scope() {
		t.Fatal("stable config changed scope")
	}
	physical := strings.Repeat("a", 64)
	other := strings.Repeat("b", 64)
	if WindowsCombinedScope(a.Scope(), physical) == WindowsCombinedScope(b.Scope(), physical) ||
		WindowsCombinedScope(a.Scope(), physical) == WindowsCombinedScope(a.Scope(), other) {
		t.Fatal("combined context did not isolate configuration and network")
	}
	for _, invalid := range []string{"", strings.Repeat("A",64), strings.Repeat("g",64), "a"} {
		if WindowsCombinedScope(invalid, physical) != "" || WindowsCombinedScope(a.Scope(), invalid) != "" {
			t.Fatal("invalid scope admitted")
		}
	}
}

func TestNFWindowsConfigScopeRulesAndGeneration(t *testing.T) {
	config := nfWindowsScopeConfig("{}")
	config.Route = &option.RouteOptions{RuleSet: []option.RuleSet{{Type:C.RuleSetTypeLocal, Tag:[]string{"geo"}}}}
	rules := WindowsConfigRuleScope(config)
	if rules == nil {
		t.Fatal("local rule candidate rejected")
	}
	generation := uint64(1)
	physical := strings.Repeat("a",64)
	provider := func() (uint64,string) { return generation, physical }
	if g, f := WindowsContext(rules,provider); g != 0 || f != "" {
		t.Fatal("partial loaded-rule scope admitted")
	}
	load(t,rules,"geo","one")
	g, f := WindowsContext(rules,provider)
	if g != 1 || !validWindowsScopeHex(f) {
		t.Fatal("complete scope unavailable")
	}
	generation++
	g2, f2 := WindowsContext(rules,provider)
	if g2 != 2 || f2 != f {
		t.Fatal("generation changed persistent disk identity")
	}
	changed := WindowsConfigRuleScope(config)
	load(t,changed,"geo","two")
	if _, f3 := WindowsContext(changed,provider); f3 == f {
		t.Fatal("changed SRS contents shared identity")
	}
	if rules.Begin("geo") {
		t.Fatal("live rule reload admitted")
	}
	if g, f := WindowsContext(rules,provider); g != 0 || f != "" {
		t.Fatal("live reload retained context")
	}
	generation = 0
	if g, f := WindowsContext(changed,provider); g != 0 || f != "" {
		t.Fatal("unknown generation admitted")
	}
}

func TestNFWindowsConfigScopeAdmission(t *testing.T) {
	for _, kind := range []string{"no-raw","invalid-json","no-dns","disabled-cache","disabled-expiry","root","no-store","fakeip","clash","remote-rules","selector","proxy"} {
		t.Run(kind,func(t *testing.T){
			config := nfWindowsScopeConfig("{}")
			switch kind {
			case "no-raw": config.RawMessage = nil
			case "invalid-json": config.RawMessage = []byte("{")
			case "no-dns": config.DNS = nil
			case "disabled-cache": config.DNS.DisableCache = true
			case "disabled-expiry": config.DNS.DisableExpire = true
			case "root": config.DNS.NFRootPersistentDNS = true
			case "no-store": config.Experimental.CacheFile.StoreDNS = false
			case "fakeip": config.Experimental.CacheFile.StoreFakeIP = true
			case "clash": config.Experimental.ClashAPI = &option.ClashAPIOptions{}
			case "remote-rules": config.Route = &option.RouteOptions{RuleSet: []option.RuleSet{{Type:C.RuleSetTypeRemote}}}
			case "selector": config.Outbounds = []option.Outbound{{Type:"selector"}}
			case "proxy": config.Outbounds = []option.Outbound{{Type:"vless"}}
			}
			if WindowsConfigRuleScope(config) != nil {
				t.Fatal("unsupported config admitted")
			}
		})
	}
}
