package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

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
	digest.Write(rootPersistentDNSConfigBytes(options.RawMessage))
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

// The managed loopback SOCKS helper uses a fresh random authentication token
// on each app startup. Only that exact credential is irrelevant to DNS scope.
// Preserve every other byte, including all outbound credentials and routing.
// Ambiguous or unexpected representations retain the full original digest.
func rootPersistentDNSConfigBytes(raw []byte) []byte {
	var config struct {
		Inbounds []struct {
			Type string `json:"type"`
			Tag string `json:"tag"`
			Listen string `json:"listen"`
			ListenPort int `json:"listen_port"`
			Users []struct {
				Username string `json:"username"`
				Password json.RawMessage `json:"password"`
			} `json:"users"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &config) != nil {
		return raw
	}
	var token string
	var tokenRaw json.RawMessage
	var matches int
	for _, inbound := range config.Inbounds {
		if inbound.Tag != "socks-in" {
			continue
		}
		matches++
		if inbound.Type != "socks" || inbound.Listen != "127.0.0.1" ||
			inbound.ListenPort <= 0 || inbound.ListenPort > 65535 ||
			len(inbound.Users) != 1 || inbound.Users[0].Username != "__asterisk_flow_v1" {
			return raw
		}
		tokenRaw = inbound.Users[0].Password
		if json.Unmarshal(tokenRaw, &token) != nil {
			return raw
		}
	}
	if matches != 1 || len(token) != 32 {
		return raw
	}
	for _, ch := range token {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f') {
			return raw
		}
	}
	quoted := []byte("\"" + token + "\"")
	if !bytes.Equal(tokenRaw, quoted) || bytes.Count(raw, quoted) != 1 {
		return raw
	}
	return bytes.Replace(raw, quoted, []byte("\"nf-root-flow-token-v1\""), 1)
}
