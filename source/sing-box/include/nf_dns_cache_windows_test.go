//go:build windows

package include

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

// Non-privileged Windows baseline: real Box, DNS router, UDP upstream and
// bbolt across independent Box lifetimes. No system DNS or TUN changes.
// Ordinary store_dns is NOT the network-scoped optional ROOT cache.
func TestNFWindowsDNSCacheBaseline(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var queries atomic.Int32
	var octet atomic.Uint32
	octet.Store(42)
	ready := make(chan struct{})
	done := make(chan error, 1)
	const question = "restart.nf-cache.invalid."
	server := &mDNS.Server{
		PacketConn: listener,
		NotifyStartedFunc: func() { close(ready) },
		Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, req *mDNS.Msg) {
			reply := new(mDNS.Msg)
			reply.SetReply(req)
			if len(req.Question) == 1 && req.Question[0].Name == question &&
				req.Question[0].Qtype == mDNS.TypeA && req.Question[0].Qclass == mDNS.ClassINET {
				reply.Answer = []mDNS.RR{&mDNS.A{
					Hdr: mDNS.RR_Header{Name: question, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 600},
					A: net.IPv4(192, 0, 2, byte(octet.Load())),
				}}
				queries.Add(1)
			} else {
				reply.Rcode = mDNS.RcodeRefused
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("DNS fixture not ready")
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Error(err)
		}
	}()
	dir := filepath.Join(t.TempDir(), "nf-dns-cache-v1")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cache.db")

	run := func(t *testing.T, id string, root bool, exercise func(adapter.DNSRouter)) {
		t.Helper()
		ctx := service.ContextWithDefaultRegistry(Context(t.Context()))
		config := fmt.Sprintf(`{
			"log":{"disabled":true},
			"dns":{"servers":[{"type":"udp","tag":"fixture","server":"127.0.0.1","server_port":%d,"detour":"local"}],
				"final":"fixture","nf_root_persistent_dns":%t},
			"outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
			"experimental":{"cache_file":{"enabled":true,"path":%q,"cache_id":%q,"store_dns":true}}
		}`, listener.LocalAddr().(*net.UDPAddr).Port, root, path, id)
		var opts option.Options
		if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
			t.Fatal(err)
		}
		instance, err := box.New(box.Options{Context: ctx, Options: opts})
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := instance.Close(); err != nil {
				t.Errorf("close Box: %v", err)
			}
		}()
		if err := instance.Start(); err != nil {
			t.Fatal(err)
		}
		router := service.FromContext[adapter.DNSRouter](ctx)
		store := service.FromContext[adapter.CacheFile](ctx)
		if router == nil || store == nil {
			t.Fatal("DNS router or cache-file service missing")
		}
		if store.StoreDNS() == root {
			t.Fatalf("unexpected DNS disk admission: root=%v store=%v", root, store.StoreDNS())
		}
		exercise(router)
	}
	expect := func(t *testing.T, router adapter.DNSRouter, answer byte, requests int32) {
		t.Helper()
		before := queries.Load()
		req := new(mDNS.Msg)
		req.SetQuestion(question, mDNS.TypeA)
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		reply, err := router.Exchange(ctx, req, adapter.DNSQueryOptions{})
		if err != nil || reply == nil || reply.Rcode != mDNS.RcodeSuccess || len(reply.Answer) != 1 {
			t.Fatalf("DNS exchange: %v %v", reply, err)
		}
		a, ok := reply.Answer[0].(*mDNS.A)
		if !ok || a.Hdr.Name != question || !a.A.Equal(net.IPv4(192, 0, 2, answer)) ||
			a.Hdr.Ttl == 0 || a.Hdr.Ttl > 600 {
			t.Fatalf("unexpected answer: %v", reply)
		}
		if got := queries.Load() - before; got != requests {
			t.Fatalf("upstream requests: got %d want %d", got, requests)
		}
	}

	t.Run("cold-and-memory", func(t *testing.T) {
		run(t, "profile-a", false, func(router adapter.DNSRouter) {
			expect(t, router, 42, 1)
			octet.Store(43)
			expect(t, router, 42, 0)
		})
	})
	if info, err := os.Stat(path); err != nil || info.Size() <= 0 {
		t.Fatalf("persistent database missing: %v", err)
	}
	t.Run("restart-and-profile-isolation", func(t *testing.T) {
		run(t, "profile-a", false, func(router adapter.DNSRouter) { expect(t, router, 42, 0) })
		run(t, "profile-b", false, func(router adapter.DNSRouter) { expect(t, router, 43, 1) })
		run(t, "profile-a", false, func(router adapter.DNSRouter) { expect(t, router, 42, 0) })
		t.Log("PASS Windows real DNS disk warm restart and cache_id isolation")
	})
	t.Run("unsupported-android-root-fails-closed", func(t *testing.T) {
		before, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		octet.Store(44)
		run(t, "profile-a", true, func(router adapter.DNSRouter) {
			expect(t, router, 44, 1)
			octet.Store(45)
			expect(t, router, 45, 1)
		})
		after, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("unsupported ROOT cache changed existing database: %v", err)
		}
		run(t, "profile-a", false, func(router adapter.DNSRouter) { expect(t, router, 42, 0) })
		t.Log("PASS unsupported ROOT mode bypasses disk without consuming or modifying legacy records")
	})
	t.Run("clear-and-reopen", func(t *testing.T) {
		run(t, "profile-a", false, func(router adapter.DNSRouter) {
			expect(t, router, 42, 0)
			router.ClearCache()
			expect(t, router, 45, 1)
		})
		run(t, "profile-a", false, func(router adapter.DNSRouter) { expect(t, router, 45, 0) })
		run(t, "profile-b", false, func(router adapter.DNSRouter) { expect(t, router, 43, 0) })
		t.Log("PASS Windows clear persists across restart without affecting another cache_id")
	})
}
