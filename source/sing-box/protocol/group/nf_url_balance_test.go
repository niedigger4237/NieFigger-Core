package group

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func s42Group(t testing.TB, mode string) *balancedURLTest {
	t.Helper()
	history := urltest.NewHistoryStorage()
	ctx := service.ContextWithPtr(pause.WithDefaultManager(t.Context()), history)
	var members []adapter.Outbound
	for i, tag := range []string{"a", "b", "c"} {
		networks := []string{"tcp", "udp"}
		if tag == "b" {
			networks = []string{"tcp"}
		}
		members = append(members, autoProxy(tag, "test", networks))
		history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: []uint16{10, 15, 65535}[i]})
	}
	g, err := NewURLTestGroup(ctx, nil, log.NewNOPFactory().Logger(), members, "", time.Hour, 1, 2*time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	g.started.Store(true)
	g.lastActive.Store(time.Now())
	g.balanced = true
	t.Cleanup(func() { g.Close() })
	tolerance := uint16(5)
	o, err := configureBalance(&URLTest{group: g}, option.URLTestOutboundOptions{NFSelection: mode, NFPoolTolerance: &tolerance})
	if err != nil {
		t.Fatal(err)
	}
	return o.(*balancedURLTest)
}

func TestNFS42Pool(t *testing.T) {
	s := s42Group(t, "round_robin")
	pick := func(network, want string) {
		t.Helper()
		o, err := s.SelectForConnection(t.Context(), network)
		if want == "" {
			if !errors.Is(err, ErrNoEligibleMember) {
				t.Fatalf("missing error: %v", err)
			}
			return
		}
		if err != nil || o.Tag() != want {
			t.Fatalf("want %s got %v %v", want, o, err)
		}
	}
	pick("tcp", "a")
	pick("udp", "a")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.SelectForConnection(ctx, "tcp"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	pick("tcp", "b")
	for _, tag := range []string{"a", "b", "c"} {
		s.group.history.DeleteURLTestHistory(tag)
	}
	pick("tcp", "")
	s.group.history.StoreURLTestHistory("b", &adapter.URLTestHistory{Delay: 65535})
	pick("tcp", "b")
	pick("udp", "")
	s.group.history.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 65534})
	pick("tcp", "b")
	pick("tcp", "a")
}

func TestNFS42Sticky(t *testing.T) {
	s := s42Group(t, "sticky")
	dst := M.ParseSocksaddr("example.invalid:443")
	first, err := s.SelectForDestination(t.Context(), "tcp", dst)
	if err != nil {
		t.Fatal(err)
	}
	s.group.membersMu.Lock()
	s.group.outbounds = slices.Clone(s.group.outbounds)
	slices.Reverse(s.group.outbounds)
	s.group.membersMu.Unlock()
	dst.Port = 80
	again, err := s.SelectForDestination(t.Context(), "tcp", dst)
	if err != nil || again != first {
		t.Fatal("sticky choice changed")
	}
	s.group.history.DeleteURLTestHistory(first.Tag())
	fallback, err := s.SelectForDestination(t.Context(), "tcp", dst)
	if err != nil || fallback == first || fallback.Tag() == "c" {
		t.Fatal("wrong failover")
	}
	s.group.history.StoreURLTestHistory(first.Tag(), &adapter.URLTestHistory{Delay: 12})
	recovered, err := s.SelectForDestination(t.Context(), "tcp", dst)
	if err != nil || recovered != first {
		t.Fatal("not restored")
	}
}

func TestNFS42Concurrent(t *testing.T) {
	s := s42Group(t, "round_robin")
	var a atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			o, err := s.SelectForConnection(t.Context(), "tcp")
			if err != nil {
				t.Error(err)
			} else if o.Tag() == "a" {
				a.Add(1)
			}
		})
	}
	wg.Wait()
	if a.Load() != 50 {
		t.Fatal("unbalanced", a.Load())
	}
}

func TestNFS42Options(t *testing.T) {
	for _, o := range []option.URLTestOutboundOptions{{NFSelection: "invalid"}, {NFStickyHash: "host"}, {NFSelection: "sticky", NFStickyHash: "unknown"}, {NFSelection: "round_robin", InterruptExistConnections: true}} {
		if _, err := configureBalance(new(URLTest), o); err == nil {
			t.Fatal("unsupported combination accepted")
		}
	}
	plain, err := configureBalance(new(URLTest), option.URLTestOutboundOptions{})
	if _, dynamic := plain.(adapter.PerConnectionGroup); dynamic || err != nil {
		t.Fatal("legacy URLTest changed")
	}
}

type s42Dormant struct{ *testAutoProxy }

func (*s42Dormant) LazyBuildPending() bool { return true }

func TestNFS42Dormant(t *testing.T) {
	s := s42Group(t, "round_robin")
	// A nil dial method would panic if a periodic check touched the cold member.
	s.group.outbounds = []adapter.Outbound{&s42Dormant{autoProxy("cold", "wireguard", []string{"tcp"})}}
	s.group.CheckOutbounds(t.Context(), false)
	if _, err := s.SelectForConnection(t.Context(), "tcp"); !errors.Is(err, ErrNoEligibleMember) {
		t.Fatal(err)
	}
}

func BenchmarkNFS42Pick(b *testing.B) {
	for _, mode := range []string{"round_robin", "sticky"} {
		b.Run(mode, func(b *testing.B) {
			s := s42Group(b, mode)
			dst := M.ParseSocksaddr("example.invalid:443")
			ctx := b.Context()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := s.SelectForDestination(ctx, "tcp", dst); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
