package dns

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"
)

type nfScopedDiskStore struct {
	raw []byte
	expiry time.Time
	read func()
	reads, writes int
	lastName string
	clearErr error
}

func (s *nfScopedDiskStore) LoadDNSCache(name, _ string, _ uint16) ([]byte, time.Time, bool) {
	s.reads++
	s.lastName = name
	if s.read != nil {
		s.read()
	}
	expiry := s.expiry
	if expiry.IsZero() {
		expiry = time.Now().Add(time.Hour)
	}
	return s.raw, expiry, true
}

func (s *nfScopedDiskStore) SaveDNSCache(name, _ string, _ uint16, _ []byte, _ time.Time) error {
	s.writes++
	s.lastName = name
	return nil
}

func (s *nfScopedDiskStore) SaveDNSCacheAsync(name, qname string, qtype uint16, raw []byte, expiry time.Time, _ logger.Logger) {
	_ = s.SaveDNSCache(name, qname, qtype, raw, expiry)
}

func (s *nfScopedDiskStore) ClearDNSCache() error { return s.clearErr }

func TestNFPersistentDNSNetworkKeyIsolation(t *testing.T) {
	a := dnsCacheKey{transportTag: "remote", physicalGeneration: 1, physicalFingerprint: strings.Repeat("a", 64)}
	b := a
	b.physicalGeneration++
	if a == b || a.persistentName() != b.persistentName() {
		t.Fatal("generation must isolate in-flight operations but not disk records")
	}
	b.physicalFingerprint = strings.Repeat("b", 64)
	if a.persistentName() == b.persistentName() {
		t.Fatal("different physical networks shared disk keys")
	}
	if a.persistentName() == (dnsCacheKey{transportTag: "remote"}).persistentName() {
		t.Fatal("scoped cache matched a legacy key")
	}
}

func TestNFPersistentDNSContextGuardsDiskIO(t *testing.T) {
	generation, fingerprint := uint64(1), strings.Repeat("a", 64)
	c := NewClient(ClientOptions{Context: context.Background(), PersistentNetworkContext: func() (uint64, string) {
		return generation, fingerprint
	}})
	message := new(dns.Msg)
	message.SetQuestion("example.test.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(message)
	raw, err := response.Pack()
	if err != nil {
		t.Fatal(err)
	}
	disk := &nfScopedDiskStore{raw: raw}
	c.dnsCache = disk
	c.cache = nil
	key := dnsCacheKey{Question: message.Question[0], transportTag: "remote", physicalGeneration: generation, physicalFingerprint: fingerprint}
	if got, _, _ := c.loadResponse(key); got == nil || disk.reads != 1 {
		t.Fatal("ready scope could not read disk")
	}
	c.storeCache(key, response, 60)
	if disk.writes != 1 || disk.lastName != key.persistentName() {
		t.Fatal("ready scope could not write disk")
	}
	// Simulate a switch while a disk lookup is in progress.
	disk.read = func() { generation++ }
	if got, _, _ := c.loadResponse(key); got != nil {
		t.Fatal("cached response survived a generation change during lookup")
	}
	c.storeCache(key, response, 60)
	if disk.writes != 1 {
		t.Fatal("old in-flight response wrote into disk")
	}
	disk.read = nil
	key.physicalGeneration = generation
	fingerprint = ""
	if got, _, _ := c.loadResponse(key); got != nil || disk.reads != 2 {
		t.Fatal("unknown scope reached disk")
	}
	c.storeCache(key, response, 60)
	if disk.writes != 1 {
		t.Fatal("unknown scope wrote to disk")
	}
	// Existing clients without the optional provider retain their behavior.
	c.persistentNetworkContext = nil
	if got, _, _ := c.loadResponse(dnsCacheKey{Question: key.Question, transportTag: "remote"}); got == nil {
		t.Fatal("legacy cache path changed")
	}
}

func TestNFPersistentDNSClearFencesInFlightQueries(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	c := NewClient(ClientOptions{Context: context.Background(), PersistentNetworkContext: func() (uint64, string) {
		return 1, fingerprint
	}})
	message := new(dns.Msg)
	message.SetQuestion("example.test.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(message)
	raw, err := response.Pack()
	if err != nil { t.Fatal(err) }
	disk := &nfScopedDiskStore{raw: raw}
	c.dnsCache = disk
	c.cache = nil
	old := dnsCacheKey{Question: message.Question[0], transportTag: "remote", physicalGeneration: 1, physicalFingerprint: fingerprint}
	c.ClearCache()
	c.storeCache(old, response, 60)
	if disk.writes != 0 { t.Fatal("pre-clear request repopulated disk") }
	if got, _, _ := c.loadResponse(old); got != nil { t.Fatal("pre-clear key could read disk") }
	fresh := old
	fresh.persistentClearEpoch = c.persistentClearEpoch.Load()
	if old.persistentName() != fresh.persistentName() { t.Fatal("process epoch changed persistent namespace") }
	c.storeCache(fresh, response, 60)
	if disk.writes != 1 { t.Fatal("post-clear request rejected") }
	disk.read = func() { c.ClearCache() }
	if got, _, _ := c.loadResponse(fresh); got != nil { t.Fatal("read spanning clear returned stale response") }
	disk.read = nil
	disk.clearErr = errors.New("clear failed")
	c.ClearCache()
	fresh.persistentClearEpoch = c.persistentClearEpoch.Load()
	c.storeCache(fresh, response, 60)
	if disk.writes != 1 { t.Fatal("failed clear allowed writes") }
	if got, _, _ := c.loadResponse(fresh); got != nil { t.Fatal("failed clear allowed reads") }
}

func TestNFPersistentDNSScopedMemoryFallback(t *testing.T) {
	generation, fingerprint := uint64(1), strings.Repeat("a", 64)
	c := NewClient(ClientOptions{Context: context.Background(), PersistentNetworkContext: func() (uint64, string) {
		return generation, fingerprint
	}})
	message := new(dns.Msg)
	message.SetQuestion("example.test.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(message)
	key := dnsCacheKey{Question: message.Question[0], transportTag: "remote", physicalGeneration: generation, physicalFingerprint: fingerprint}
	c.storeCache(key, response, 60)
	if got, _, _ := c.loadResponse(key); got == nil {
		t.Fatal("known scope without disk did not use memory")
	}
	generation++
	if got, _, _ := c.loadResponse(key); got != nil {
		t.Fatal("memory response crossed network generation")
	}
	key.physicalGeneration = generation
	fingerprint = ""
	key.physicalFingerprint = ""
	c.storeCache(key, response, 60)
	if got, _, _ := c.loadResponse(key); got != nil {
		t.Fatal("unknown network admitted memory cache")
	}
	fingerprint = strings.Repeat("b", 64)
	key.physicalFingerprint = fingerprint
	c.storeCache(key, response, 60)
	c.ClearCache()
	if got, _, _ := c.loadResponse(key); got != nil {
		t.Fatal("memory response survived clear")
	}
}

func TestNFPersistentDNSTransportAdmission(t *testing.T) {
	c := &Client{persistentNetworkContext: func() (uint64, string) {
		return 1, strings.Repeat("a", 64)
	}}
	for _, kind := range []string{"udp", "tcp", "tls", "https", "quic", "h3"} {
		if !c.persistentTransportCacheAllowed(kind) { t.Fatalf("static transport %s rejected", kind) }
	}
	for _, kind := range []string{"nf-android-system", "local", "hosts", "fakeip",
		"dhcp", "mdns", "tailscale", "sdns", "fallback", "openconnect", "openvpn", "legacy", "", "unknown"} {
		if c.persistentTransportCacheAllowed(kind) { t.Fatalf("unverified transport %s admitted", kind) }
		if (&Client{}).persistentTransportCacheAllowed(kind) == false { t.Fatalf("legacy transport %s changed", kind) }
	}
}

func TestNFPersistentDNSDirectRemoteAndECSIsolation(t *testing.T) {
	base := dnsCacheKey{transportTag: "remote", physicalGeneration: 1, physicalFingerprint: strings.Repeat("a", 64)}
	direct := base
	direct.transportTag = "direct"
	ecs := base
	ecs.clientSubnet = netip.MustParsePrefix("192.0.2.0/24")
	environment := base
	environment.environment = 42
	seen := make(map[string]bool)
	for _, key := range []dnsCacheKey{base, direct, ecs, environment} {
		name := key.persistentName()
		if seen[name] { t.Fatal("different DNS route/option scopes shared a disk bucket") }
		seen[name] = true
	}
}

func TestNFPersistentDNSFreshDiskBeatsStaleRAM(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	c := NewClient(ClientOptions{
		Context: context.Background(), OptimisticTimeout: time.Hour,
		PersistentNetworkContext: func() (uint64, string) { return 1, fingerprint },
	})
	request := new(dns.Msg)
	request.SetQuestion("example.test.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	raw, err := response.Pack()
	if err != nil { t.Fatal(err) }
	disk := &nfScopedDiskStore{raw: raw, expiry: time.Now().Add(time.Hour)}
	c.dnsCache = disk
	key := dnsCacheKey{Question: request.Question[0], transportTag: "remote", physicalGeneration: 1, physicalFingerprint: fingerprint}
	c.cache.AddWithLifetime(key, response.Copy(), -time.Minute)
	if got, _, stale := c.loadMemoryResponse(key); got == nil || !stale {
		t.Fatal("test fixture did not create stale memory")
	}
	if got, ttl, stale := c.loadResponse(key); got == nil || stale || ttl <= 0 || disk.reads != 1 {
		t.Fatal("fresh disk answer masked by stale memory")
	}
	disk.expiry = time.Now().Add(-time.Minute)
	if got, _, stale := c.loadResponse(key); got == nil || !stale {
		t.Fatal("optimistic fallback lost")
	}
	c.cache.AddWithLifetime(key, response.Copy(), time.Minute)
	reads := disk.reads
	if got, _, stale := c.loadResponse(key); got == nil || stale || disk.reads != reads {
		t.Fatal("fresh memory hit performed disk I/O")
	}
}

func TestNFPersistentDNSClearFailureKeepsFreshMemory(t *testing.T) {
	fingerprint := strings.Repeat("b", 64)
	c := NewClient(ClientOptions{
		Context: context.Background(),
		PersistentNetworkContext: func() (uint64, string) { return 1, fingerprint },
	})
	request := new(dns.Msg)
	request.SetQuestion("example.test.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	raw, err := response.Pack()
	if err != nil { t.Fatal(err) }
	disk := &nfScopedDiskStore{raw: raw, clearErr: errors.New("disk failure")}
	c.dnsCache = disk
	key := dnsCacheKey{Question: request.Question[0], transportTag: "remote", physicalGeneration: 1, physicalFingerprint: fingerprint}
	c.storeCache(key, response, 60)
	c.ClearCache()
	c.storeCache(key, response, 60)
	if got, _, _ := c.loadResponse(key); got != nil {
		t.Fatal("pre-clear key survived")
	}
	key.persistentClearEpoch = c.persistentClearEpoch.Load()
	if got, _, _ := c.loadResponse(key); got != nil || disk.reads != 0 {
		t.Fatal("failed disk clear allowed old disk data")
	}
	c.storeCache(key, response, 60)
	if got, _, _ := c.loadResponse(key); got == nil || disk.writes != 1 || disk.reads != 0 {
		t.Fatal("post-clear scoped RAM fallback unavailable or disk reused")
	}
}

func TestNFPersistentDNSQuestionClassAdmission(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	c := NewClient(ClientOptions{Context: context.Background(), PersistentNetworkContext: func() (uint64, string) { return 1, fingerprint }})
	request := new(dns.Msg)
	request.SetQuestion("example.test.", dns.TypeTXT)
	key := dnsCacheKey{Question: request.Question[0], transportTag: "remote", physicalGeneration: 1, physicalFingerprint: fingerprint}
	response := new(dns.Msg)
	response.SetReply(request)
	response.Question[0].Qclass = dns.ClassCHAOS
	raw, err := response.Pack()
	if err != nil { t.Fatal(err) }
	disk := &nfScopedDiskStore{raw: raw}
	c.dnsCache = disk
	if got, _, _ := c.loadResponse(key); got != nil || disk.reads != 1 {
		t.Fatal("previous disk entry from another DNS class was admitted")
	}
	key.Qclass = dns.ClassCHAOS
	c.storeCache(key, response, 60)
	if got, _, _ := c.loadResponse(key); got != nil || disk.writes != 0 || disk.reads != 1 {
		t.Fatal("non-IN class accessed the optional cache")
	}
	if !(&Client{}).persistentQuestionCacheAllowed(dns.ClassCHAOS) {
		t.Fatal("ordinary cache admission changed")
	}
}

func TestNFPersistentDNSOptimisticRefreshBudget(t *testing.T) {
	c := &Client{persistentNetworkContext: func() (uint64, string) { return 1, strings.Repeat("a", 64) }}
	for i := 0; i < maxPersistentDNSRefresh; i++ {
		if !c.tryAcquirePersistentRefresh() { t.Fatal("refresh budget exhausted early") }
	}
	if c.tryAcquirePersistentRefresh() { t.Fatal("refresh budget exceeded") }
	c.releasePersistentRefresh()
	if !c.tryAcquirePersistentRefresh() { t.Fatal("refresh slot not released") }
	for i := 0; i < maxPersistentDNSRefresh; i++ { c.releasePersistentRefresh() }
	if c.persistentRefreshCount.Load() != 0 { t.Fatal("refresh budget leaked") }
	legacy := &Client{}
	for i := 0; i < maxPersistentDNSRefresh*2; i++ {
		if !legacy.tryAcquirePersistentRefresh() { t.Fatal("ordinary refresh throttled") }
		legacy.releasePersistentRefresh()
	}
	if legacy.persistentRefreshCount.Load() != 0 { t.Fatal("ordinary refresh accounting changed") }
}

type nfStaticCacheTransport struct {
	fakeDNSTransport
}

func (t *nfStaticCacheTransport) Type() string { return C.DNSTypeUDP }

func TestNFPersistentDNSCDBypassesCache(t *testing.T) {
	c := NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger(),
		PersistentNetworkContext: func() (uint64, string) { return 1, strings.Repeat("a", 64) }})
	transport := &nfStaticCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: "remote", address: netip.MustParseAddr("192.0.2.1")}}
	request := new(dns.Msg).SetQuestion("cd.test.", dns.TypeA)
	query := func(cd bool) {
		message := request.Copy()
		message.CheckingDisabled = cd
		if _, err := c.Exchange(context.Background(), transport, message, adapter.DNSQueryOptions{}, nil); err != nil {
			t.Fatal(err)
		}
	}
	query(false)
	query(false)
	query(true)
	query(true)
	query(false)
	if transport.queryCount.Load() != 3 {
		t.Fatal("CD query used or replaced a normal RAM entry")
	}
	disk := &nfScopedDiskStore{}
	c.dnsCache = disk
	query(true)
	query(true)
	if disk.reads != 0 || disk.writes != 0 || transport.queryCount.Load() != 5 {
		t.Fatal("CD query reached persistent storage")
	}
	request.CheckingDisabled = true
	if (&Client{}).persistentRequestCacheAllowed(request) == false {
		t.Fatal("ordinary cache admission changed")
	}
}

func TestNFPersistentDNSResponseOptionIsolation(t *testing.T) {
	c := NewClient(ClientOptions{Context: context.Background(), PersistentNetworkContext: func() (uint64, string) {
		return 1, strings.Repeat("a", 64)
	}})
	transport := &nfStaticCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: "remote"}}
	message := new(dns.Msg).SetQuestion("options.test.", dns.TypeHTTPS)
	zero, sixty, other := uint32(0), uint32(60), uint32(120)
	options := []adapter.DNSQueryOptions{
		{}, {RewriteTTL: &zero}, {RewriteTTL: &sixty}, {RewriteTTL: &other},
		{Strategy: C.DomainStrategyIPv4Only}, {Strategy: C.DomainStrategyIPv6Only},
		{Strategy: C.DomainStrategyIPv4Only, RewriteTTL: &sixty},
	}
	keys := make(map[dnsCacheKey]bool)
	names := make(map[string]bool)
	for _, opt := range options {
		key := c.newCacheKey(transport, message.Question[0], message, opt)
		if keys[key] || names[key.persistentName()] {
			t.Fatal("different response options share RAM or disk cache")
		}
		keys[key], names[key.persistentName()] = true, true
	}
	legacy := &Client{}
	first := legacy.newCacheKey(transport, message.Question[0], message, options[0])
	for _, opt := range options[1:] {
		if legacy.newCacheKey(transport, message.Question[0], message, opt) != first {
			t.Fatal("ordinary cache key changed")
		}
	}
}

func TestNFPersistentDNSRewriteTTLExchange(t *testing.T) {
	c := NewClient(ClientOptions{Context: context.Background(), Logger: log.NewNOPFactory().Logger(),
		PersistentNetworkContext: func() (uint64, string) { return 1, strings.Repeat("a", 64) }})
	transport := &nfStaticCacheTransport{fakeDNSTransport: fakeDNSTransport{tag: "remote", address: netip.MustParseAddr("192.0.2.1")}}
	message := new(dns.Msg).SetQuestion("ttl.test.", dns.TypeA)
	for _, ttl := range []uint32{60, 120, 60} {
		response, err := c.Exchange(context.Background(), transport, message.Copy(), adapter.DNSQueryOptions{RewriteTTL: &ttl}, nil)
		if err != nil { t.Fatal(err) }
		if len(response.Answer) != 1 || response.Answer[0].Header().Ttl > ttl || response.Answer[0].Header().Ttl < ttl-1 {
			t.Fatalf("unexpected TTL for rewrite %d: %v", ttl, response)
		}
	}
	if transport.queryCount.Load() != 2 {
		t.Fatal("TTL variants did not cache independently")
	}
}
