package main

import (
	"testing"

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
