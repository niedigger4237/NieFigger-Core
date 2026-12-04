package dns

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing/common/logger"
)

type nfScopedDiskStore struct {
	raw []byte
	read func()
	reads, writes int
	lastName string
}

func (s *nfScopedDiskStore) LoadDNSCache(name, _ string, _ uint16) ([]byte, time.Time, bool) {
	s.reads++
	s.lastName = name
	if s.read != nil {
		s.read()
	}
	return s.raw, time.Now().Add(time.Hour), true
}

func (s *nfScopedDiskStore) SaveDNSCache(name, _ string, _ uint16, _ []byte, _ time.Time) error {
	s.writes++
	s.lastName = name
	return nil
}

func (s *nfScopedDiskStore) SaveDNSCacheAsync(name, qname string, qtype uint16, raw []byte, expiry time.Time, _ logger.Logger) {
	_ = s.SaveDNSCache(name, qname, qtype, raw, expiry)
}

func (s *nfScopedDiskStore) ClearDNSCache() error { return nil }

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
