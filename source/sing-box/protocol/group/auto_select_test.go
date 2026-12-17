package group

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func startAuto(t *testing.T, ctx context.Context, m *testAutoManager, opts option.AutoSelectOutboundOptions) (*AutoSelect, *adapter.Scope) {
	t.Helper()
	ctx = service.ContextWith[adapter.OutboundManager](ctx, m)
	logger := log.NewNOPFactory().Logger()
	raw, err := NewAutoSelect(ctx, nil, logger, "auto", opts)
	if err != nil {
		t.Fatal(err)
	}
	g := raw.(*AutoSelect)
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() {
		if err := scope.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, stage := range adapter.ListStartStages {
		if _, err := g.SelectForConnection(ctx, "tcp"); err == nil {
			t.Fatal("group active before start")
		}
		if err := scope.Start("auto", g, stage); err != nil {
			t.Fatal(err)
		}
	}
	return g, scope
}

func TestAutoSelectDispatch(t *testing.T) {
	m := autoManager()
	dst := M.ParseSocksaddr("service.invalid:443")
	var tags []string
	for tag, out := range m.entries {
		p := out.(*testAutoProxy)
		p.dial = func(ctx context.Context, n string, d M.Socksaddr) (net.Conn, error) {
			if d != dst {
				t.Errorf("changed destination %v", d)
			}
			tags = append(tags, tag+"-"+n)
			conn, peer := net.Pipe()
			go func() { defer peer.Close(); io.Copy(peer, peer) }()
			return conn, nil
		}
		p.listen = func(ctx context.Context, d M.Socksaddr) (net.PacketConn, error) {
			if d != dst {
				t.Errorf("changed UDP destination %v", d)
			}
			tags = append(tags, tag+"-packet")
			return net.ListenPacket("udp4", "127.0.0.1:0")
		}
	}
	g, scope := startAuto(t, t.Context(), m, autoOptions(roundRobin))
	if !slices.Equal(g.Network(), []string{"tcp", "udp"}) || g.Selected("tcp") != nil || RealTag(g, "tcp") != "auto" {
		t.Fatal("wrong group capabilities or sticky selection")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := g.DialContext(ctx, "tcp", dst); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := g.ListenPacket(ctx, dst); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, n := range []string{"tcp", "udp", "tcp", "tcp"} {
		conn, err := g.DialContext(t.Context(), n, dst)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		g.InterfaceUpdated(t.Context())
		if _, err := conn.Write([]byte{7}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			t.Fatal(err)
		}
	}
	packet, err := g.ListenPacket(t.Context(), dst)
	if err != nil {
		t.Fatal(err)
	}
	packet.Close()
	if !slices.Equal(tags, []string{"a-tcp", "a-udp", "b-tcp", "a-tcp", "a-packet"}) {
		t.Fatal(tags)
	}
	if _, err := g.DialContext(t.Context(), "icmp", dst); err == nil {
		t.Fatal("ICMP accepted")
	}
	scope.Close()
	if _, err := g.ListenPacket(t.Context(), dst); !errors.Is(err, ErrNoEligibleMember) {
		t.Fatal(err)
	}
}

func TestAutoSelectParallelRotation(t *testing.T) {
	m := autoManager()
	m.entries["b"] = autoProxy("b", C.TypeVLESS, []string{"tcp", "udp"})
	g, _ := startAuto(t, t.Context(), m, autoOptions(roundRobin))
	var a, b atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			member, err := g.SelectForConnection(t.Context(), "tcp")
			if err != nil {
				t.Error(err)
				return
			}
			if member.Tag() == "a" {
				a.Add(1)
			} else if member.Tag() == "b" {
				b.Add(1)
			}
		})
	}
	wg.Wait()
	if a.Load() != 100 || b.Load() != 100 {
		t.Fatalf("rotation %d %d", a.Load(), b.Load())
	}
}

func TestAutoSelectNetworkFiltering(t *testing.T) {
	m := autoManager()
	m.entries["a"] = autoProxy("a", C.TypeSOCKS, []string{"udp"})
	g, _ := startAuto(t, t.Context(), m, autoOptions(random))
	for _, network := range []string{"tcp", "udp"} {
		got, err := g.SelectForConnection(t.Context(), network)
		if err != nil || !slices.Equal(got.Network(), []string{network}) {
			t.Fatalf("%s %v", network, err)
		}
	}
	opts := autoOptions(roundRobin)
	opts.Members = opts.Members[1:]
	g, _ = startAuto(t, t.Context(), m, opts)
	if _, err := g.ListenPacket(t.Context(), M.Socksaddr{}); !errors.Is(err, ErrNoEligibleMember) {
		t.Fatal(err)
	}
}

func probeResponse() net.Conn {
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		if req, err := http.ReadRequest(bufio.NewReader(peer)); err == nil {
			req.Body.Close()
			io.WriteString(peer, "HTTP/1.1 204 No Content\r\n\r\n")
		}
	}()
	return client
}

func observedOptions(strategy string) option.AutoSelectOutboundOptions {
	opts := autoOptions(strategy)
	opts.Observer = &option.AutoSelectObserverOptions{Type: "observatory", EnableConcurrency: true, Interval: badoption.Duration(8 * time.Hour), Destination: "http://probe.invalid"}
	return opts
}

func TestAutoSelectStrategiesAndOutage(t *testing.T) {
	for _, strategy := range []string{leastPing, leastLoad, random, roundRobin, weightedRandom, weightedRoundRobin} {
		t.Run(strategy, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := autoManager()
				var offline atomic.Bool
				for tag, out := range m.entries {
					out.(*testAutoProxy).dial = func(ctx context.Context, n string, addr M.Socksaddr) (net.Conn, error) {
						if addr.String() != "probe.invalid:80" {
							t.Error("unexpected dial")
						}
						if offline.Load() {
							return nil, errors.New("down")
						}
						if tag == "a" {
							time.Sleep(50 * time.Millisecond)
						} else {
							time.Sleep(30 * time.Millisecond)
						}
						return probeResponse(), nil
					}
				}
				opts := observedOptions(strategy)
				if strategy == weightedRandom || strategy == weightedRoundRobin {
					opts.Weights = []option.AutoSelectWeight{{Tag: "edge-A", Weight: 2}}
				}
				if strategy == leastLoad {
					opts.LeastLoad = &option.AutoSelectLoadOptions{Expected: 1, Costs: []option.AutoSelectCost{{Match: "edge-B", Value: 4}}}
				}
				g, _ := startAuto(t, t.Context(), m, opts)
				synctest.Wait()
				_, err := g.SelectForConnection(t.Context(), "tcp")
				if (err != nil) != (strategy == leastPing || strategy == leastLoad) {
					t.Fatalf("unobserved: %v", err)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				got, err := g.SelectForConnection(t.Context(), "tcp")
				if err != nil || (strategy == leastPing && got.Tag() != "b") || (strategy == leastLoad && got.Tag() != "a") {
					t.Fatalf("selection %v %v", got, err)
				}
				udp, err := g.SelectForConnection(t.Context(), "udp")
				if err != nil || udp.Tag() != "a" {
					t.Fatalf("udp: %v %v", udp, err)
				}
				offline.Store(true)
				g.InterfaceUpdated(t.Context())
				synctest.Wait()
				if _, err := g.SelectForConnection(t.Context(), "tcp"); !errors.Is(err, ErrNoEligibleMember) {
					t.Fatalf("offline: %v", err)
				}
				time.Sleep(2 * time.Hour)
				offline.Store(false)
				// Failure stays closed while a single retry starts.
				if _, err := g.SelectForConnection(t.Context(), "tcp"); !errors.Is(err, ErrNoEligibleMember) {
					t.Fatalf("retry: %v", err)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if _, err := g.SelectForConnection(t.Context(), "tcp"); err != nil {
					t.Fatalf("no recovery: %v", err)
				}
			})
		})
	}
}

func TestAutoSelectBurstNetworkWakeAndStop(t *testing.T) {
	for _, strategy := range []string{leastLoad, weightedRandom, weightedRoundRobin} {
		t.Run(strategy, func(t *testing.T) { burstWake(t, strategy) })
	}
}
func burstWake(t *testing.T, strategy string) {
	synctest.Test(t, func(t *testing.T) {
		ctx := pause.WithDefaultManager(t.Context())
		pm := service.FromContext[pause.Manager](ctx)
		opts := observedOptions(strategy)
		if strategy != leastLoad {
			opts.Weights = []option.AutoSelectWeight{{Tag: "edge-A", Weight: 1000000}}
		}
		opts.Observer.Type = "burstObservatory"
		opts.Observer.EnableConcurrency = false
		opts.Observer.Sampling = 1
		opts.Members = opts.Members[:1]
		m := autoManager()
		var stalled atomic.Bool
		var active, completed atomic.Int32
		m.entries["a"].(*testAutoProxy).dial = func(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
			active.Add(1)
			defer active.Add(-1)
			if stalled.Load() {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			completed.Add(1)
			return probeResponse(), nil
		}
		g, scope := startAuto(t, ctx, m, opts)
		synctest.Wait()
		if _, err := g.SelectForConnection(ctx, "tcp"); err != nil {
			t.Fatal(err)
		}
		for _, event := range []struct{ pause, wake func() }{{pm.DevicePause, pm.DeviceWake}, {pm.NetworkPause, pm.NetworkWake}} {
			event.pause()
			synctest.Wait()
			before := completed.Load()
			time.Sleep(48 * time.Hour)
			if _, err := g.SelectForConnection(ctx, "tcp"); err == nil || completed.Load() != before {
				t.Fatal("probe or route during pause")
			}
			event.wake()
			synctest.Wait()
			if _, err := g.SelectForConnection(ctx, "tcp"); err != nil || completed.Load() <= before {
				t.Fatal("wake did not force new burst check")
			}
		}
		stalled.Store(true)
		g.InterfaceUpdated(ctx)
		synctest.Wait()
		if _, err := g.SelectForConnection(ctx, "tcp"); (err == nil) == (strategy == leastLoad) || active.Load() != 1 {
			t.Fatal("old network result reused")
		}
		g.InterfaceUpdated(ctx)
		synctest.Wait()
		if active.Load() != 1 {
			t.Fatal("overlapping or missing replacement probe")
		}
		if err := scope.Close(); err != nil || active.Load() != 0 {
			t.Fatalf("shutdown: %v %v", err, active.Load())
		}
		pm.DevicePause()
		pm.DeviceWake()
		g.InterfaceUpdated(ctx)
		synctest.Wait()
		if active.Load() != 0 {
			t.Fatal("observer restarted after close")
		}
	})
}

func TestAutoSelectExpiredAndRebound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		opts := observedOptions(leastLoad)
		opts.Members = opts.Members[:1]
		opts.Observer = &option.AutoSelectObserverOptions{
			Type: "burstObservatory", Sampling: 1, Interval: badoption.Duration(10 * time.Second),
			Destination: "http://probe.invalid", Connectivity: "http://control.invalid", ConnectivityOutbound: "b",
		}
		m := autoManager()
		var initial atomic.Bool
		down := func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("network down") }
		m.entries["a"].(*testAutoProxy).dial = func(ctx context.Context, n string, addr M.Socksaddr) (net.Conn, error) {
			if initial.Swap(true) {
				return down(ctx, n, addr)
			}
			return probeResponse(), nil
		}
		m.entries["b"].(*testAutoProxy).dial = down
		g, scope := startAuto(t, t.Context(), m, opts)
		synctest.Wait()
		if _, err := g.SelectForConnection(t.Context(), "tcp"); err != nil {
			t.Fatal(err)
		}
		// Replacing a group with the same tags never copies its observations.
		other := autoManager()
		other.entries["a"].(*testAutoProxy).dial = down
		other.entries["b"].(*testAutoProxy).dial = down
		next, _ := startAuto(t, t.Context(), other, opts)
		synctest.Wait()
		if _, err := next.SelectForConnection(t.Context(), "tcp"); !errors.Is(err, ErrNoEligibleMember) {
			t.Fatal("reused observation")
		}
		time.Sleep(20*time.Second + time.Nanosecond)
		synctest.Wait()
		status, err := g.Status()
		if err != nil || len(status.TCPPool) != 0 || status.Members[0].State != "expired" || status.Members[0].LastCheck == nil {
			t.Fatalf("unexpected expiry: %+v %v", status, err)
		}
		if _, err := g.SelectForConnection(t.Context(), "udp"); !errors.Is(err, ErrNoEligibleMember) {
			t.Fatal("expired member reused")
		}
		scope.Close()
	})
}

// The registry test exercises real Reality constructors. These deterministic
// in-memory peers exercise successful probes and data dispatch on the same shape.
func TestAutoSelectHappConcurrentConnections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &testAutoManager{entries: make(map[string]adapter.Outbound)}
		opts := option.AutoSelectOutboundOptions{
			Strategy: leastLoad,
			LeastLoad: &option.AutoSelectLoadOptions{Expected: 1, Tolerance: 1, MaxRTT: badoption.Duration(3 * time.Second),
				Baselines: []badoption.Duration{badoption.Duration(3 * time.Second)}},
			Observer: &option.AutoSelectObserverOptions{Type: "burstObservatory", Sampling: 1, Timeout: badoption.Duration(3 * time.Second),
				Interval: badoption.Duration(8 * time.Hour), Destination: "http://probe.invalid"},
		}
		var connections atomic.Int32
		for i := range 14 {
			tag := fmt.Sprintf("nf-%d", i+1)
			opts.Members = append(opts.Members, option.AutoSelectMember{Tag: fmt.Sprintf("proxy-%d", i+1), Outbound: tag})
			proxy := autoProxy(tag, C.TypeVLESS, []string{"tcp", "udp"})
			proxy.dial = func(ctx context.Context, n string, dst M.Socksaddr) (net.Conn, error) {
				switch dst.Fqdn {
				case "probe.invalid":
					time.Sleep(time.Duration(100+10*i) * time.Millisecond)
					return probeResponse(), nil
				case "data.invalid":
					connections.Add(1)
					conn, peer := net.Pipe()
					go func() {
						defer peer.Close()
						io.WriteString(peer, tag)
					}()
					return conn, nil
				default:
					return nil, errors.New("unexpected target")
				}
			}
			m.entries[tag] = proxy
		}
		g, _ := startAuto(t, t.Context(), m, opts)
		time.Sleep(time.Second)
		synctest.Wait()
		before, err := g.Status()
		if err != nil || !slices.Equal(before.TCPPool, g.All()) || !slices.Equal(before.UDPPool, g.All()) {
			t.Fatalf("incomplete pool: %+v %v", before, err)
		}
		var wg sync.WaitGroup
		for range 64 {
			wg.Go(func() {
				conn, err := g.DialContext(t.Context(), "tcp", M.ParseSocksaddr("data.invalid:443"))
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				tag, err := io.ReadAll(conn)
				if err != nil || !slices.Contains(before.TCPPool, string(tag)) {
					t.Errorf("bad connection %q %v", tag, err)
				}
			})
		}
		wg.Wait()
		if connections.Load() != 64 || g.Selected("tcp") != nil {
			t.Fatal("multiple dispatch or sticky selection")
		}
	})
}
