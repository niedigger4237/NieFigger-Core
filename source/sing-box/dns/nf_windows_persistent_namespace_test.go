package dns

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
)

func TestNFWindowsPersistentDNSNamespace(t *testing.T) {
	generation := uint64(1)
	fingerprint := strings.Repeat("a",64)
	provider := func() (uint64,string) { return generation,fingerprint }
	root := NewClient(ClientOptions{Context:context.Background(),PersistentNetworkContext:provider})
	windows := NewClient(ClientOptions{Context:context.Background(),PersistentNetworkContext:provider,PersistentWindowsNamespace:true})
	legacy := NewClient(ClientOptions{Context:context.Background()})
	transport := &nfStaticCacheTransport{fakeDNSTransport:fakeDNSTransport{tag:"remote"}}
	request := new(dns.Msg)
	request.SetQuestion("test.invalid.",dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	rootKey := root.newCacheKey(transport,request.Question[0],request,adapter.DNSQueryOptions{})
	winKey := windows.newCacheKey(transport,request.Question[0],request,adapter.DNSQueryOptions{})
	legacyKey := legacy.newCacheKey(transport,request.Question[0],request,adapter.DNSQueryOptions{})
	if rootKey.persistentName() != "remote\x02nf-root-v1:"+fingerprint ||
		winKey.persistentName() != "remote\x02nf-windows-v1:"+fingerprint ||
		legacyKey.persistentName() != "remote" {
		t.Fatal("platform namespace mismatch")
	}
	if windows.persistentContextCurrent(rootKey) || root.persistentContextCurrent(winKey) {
		t.Fatal("platform key crossed context")
	}
	disk := &nfScopedDiskStore{}
	windows.dnsCache = disk
	windows.storeCache(winKey,response,60)
	if disk.writes != 1 || disk.lastName != winKey.persistentName() {
		t.Fatal("Windows disk write used wrong namespace")
	}
	generation++
	windows.storeCache(winKey,response,60)
	if disk.writes != 1 {
		t.Fatal("stale generation wrote into cache")
	}
	fresh := windows.newCacheKey(transport,request.Question[0],request,adapter.DNSQueryOptions{})
	if fresh == winKey || fresh.persistentName() != winKey.persistentName() {
		t.Fatal("generation did not isolate in-flight work or changed disk name")
	}
	fingerprint = ""
	windows.storeCache(fresh,response,60)
	if disk.writes != 1 {
		t.Fatal("unknown context wrote into disk")
	}
}
