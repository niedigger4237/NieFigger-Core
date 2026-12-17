package autoselect

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func testMember(tag string, dial func(context.Context, M.Socksaddr) (net.Conn, error)) Member {
	return Member{tag, &testProxy{tag: "nf-" + tag, kind: C.TypeVLESS, dial: dial}}
}

func observe(t *testing.T, cfg ObserverConfig, members ...Member) *Observer {
	t.Helper()
	o, err := StartObserver(t.Context(), cfg, members)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { o.Close() })
	return o
}

func TestObserverDefaults(t *testing.T) {
	members := []Member{testMember("a", nil)}
	p, err := preparePlan(ObserverConfig{Mode: Observatory}, members)
	if err != nil || p.Destination != "https://www.google.com/generate_204" || p.Interval != 10*time.Second ||
		p.Parallelism != 1 || p.HTTPMethod != "GET" || p.Timeout != 5*time.Second || p.Sampling != 1 {
		t.Fatalf("ordinary defaults: %+v %v", p, err)
	}
	p, err = preparePlan(ObserverConfig{Mode: BurstObservatory}, members)
	if err != nil || p.Destination != "https://connectivitycheck.gstatic.com/generate_204" || p.Interval != time.Minute ||
		p.HTTPMethod != "HEAD" || p.Sampling != 10 || p.validity != 20*time.Minute || p.control != nil {
		t.Fatalf("burst defaults: %+v %v", p, err)
	}
	p, err = preparePlan(ObserverConfig{Mode: BurstObservatory, Interval: time.Second, HTTPMethod: " GET "}, members)
	if err != nil || p.Interval != 10*time.Second || !p.target.readBody {
		t.Fatalf("burst settings: %+v %v", p, err)
	}
}

func TestInvalidPlanStartsNoProbes(t *testing.T) {
	a := testMember("a", nil)
	direct := &testProxy{kind: C.TypeDirect, tag: "different-tag"}
	for _, members := range [][]Member{
		nil, {a, {}}, {a, testMember("a", nil)}, {a, {"b", a.Outbound}},
		{{"missing", nil}}, {{"missing", (*testProxy)(nil)}},
		{{"proxy", direct}}, {{"proxy", &testProxy{kind: C.TypeSelector, tag: "nested"}}},
		{{"proxy", &testProxy{kind: C.TypeURLTest, tag: "nested"}}},
	} {
		if o, err := StartObserver(t.Context(), ObserverConfig{Mode: Observatory}, members); err == nil || o != nil {
			t.Fatal("accepted invalid members")
		}
	}
	for i, c := range []ObserverConfig{
		{}, {Mode: Observatory, Interval: math.MaxInt64}, {Mode: Observatory, Timeout: -1},
		{Mode: Observatory, Parallelism: maxParallelism + 1}, {Mode: Observatory, Sampling: 1},
		{Mode: BurstObservatory, Sampling: MaxSamples + 1}, {Mode: BurstObservatory, Sampling: -1},
		{Mode: BurstObservatory, Interval: math.MaxInt64}, {Mode: BurstObservatory, Destination: "ftp://check.invalid"},
		{Mode: BurstObservatory, Connectivity: "https://check.invalid"},
		{Mode: BurstObservatory, Connectivity: "https://check.invalid", ConnectivityOutbound: direct},
		{Mode: BurstObservatory, ConnectivityOutbound: a.Outbound},
		{Mode: BurstObservatory, Connectivity: "ftp://invalid", ConnectivityOutbound: a.Outbound},
	} {
		if o, err := StartObserver(t.Context(), c, []Member{a}); err == nil || o != nil {
			t.Fatalf("accepted invalid config %d", i)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if o, err := StartObserver(ctx, ObserverConfig{Mode: Observatory}, []Member{a}); !errors.Is(err, context.Canceled) || o != nil {
		t.Fatalf("started after parent cancellation: %v", err)
	}
}

func TestSequentialObservatory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls []string
		member := func(tag string) Member {
			return testMember(tag, func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
				calls = append(calls, tag)
				if len(calls) == 3 {
					return nil, errors.New("offline")
				}
				time.Sleep(15500 * time.Microsecond)
				return responsePipe(noContent, func(req *http.Request) {
					if req.Method != "GET" {
						t.Errorf("ordinary probe method: %v", req.Method)
					}
				}), nil
			})
		}
		members := []Member{member("b"), member("a")}
		o := observe(t, ObserverConfig{Mode: Observatory, Destination: "http://check.invalid", Interval: time.Second}, members...)
		members[0] = Member{}
		synctest.Wait()
		if len(o.Snapshot()) != 0 {
			t.Fatal("probe was published before it finished")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		first := o.Snapshot()
		if len(first) != 1 || first[0] != observation("a", 15, 15, 1, 0) {
			t.Fatalf("ordinary status: %+v", first)
		}
		first[0].Tag = "mutated"
		time.Sleep(time.Second)
		synctest.Wait()
		if got := o.Snapshot(); len(got) != 2 || got[0].Tag != "a" || got[1].Tag != "b" {
			t.Fatalf("mutated or missing result: %+v", got)
		}
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		got := o.Snapshot()
		o.Close()
		if !slices.Equal(calls, []string{"a", "b", "a"}) || len(got) != 2 || got[0].Failed != 1 || LeastPing([]string{"a", "b"}, got) != "b" {
			t.Fatalf("failed member reused: %v %+v", calls, got)
		}
	})
}

func TestBoundedSweepsAndShutdown(t *testing.T) {
	for _, mode := range []MonitorMode{Observatory, BurstObservatory} {
		synctest.Test(t, func(t *testing.T) {
			var active, calls atomic.Int32
			members := make([]Member, 7)
			for i := range members {
				members[i] = testMember(fmt.Sprint(i), func(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
					if active.Add(1) > 3 {
						t.Error("parallelism exceeded")
					}
					defer active.Add(-1)
					calls.Add(1)
					<-ctx.Done()
					return nil, ctx.Err()
				})
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cfg := ObserverConfig{Mode: mode, Timeout: time.Second, Interval: time.Second, Parallelism: 3, EnableConcurrency: true}
			o, err := StartObserver(ctx, cfg, members)
			if err != nil {
				t.Fatal(err)
			}
			defer o.Close()
			synctest.Wait()
			if active.Load() != 3 || len(o.Snapshot()) != 0 {
				t.Fatal("initial parallelism or unobserved state")
			}
			time.Sleep(1500 * time.Millisecond)
			synctest.Wait()
			got := o.Snapshot()
			if len(got) != 3 || got[0].Failed != 1 || LeastPing([]string{got[0].Tag}, got) != "" || calls.Load() != 6 {
				t.Fatalf("timeout state %v, calls %d", got, calls.Load())
			}
			if mode == Observatory {
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if calls.Load() != 10 || active.Load() != 3 {
					t.Fatal("concurrent sweep interval not respected")
				}
				cancel()
				<-o.done
			}
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() { o.Snapshot(); o.Close() })
			}
			wg.Wait()
			before := calls.Load()
			time.Sleep(24 * time.Hour)
			if active.Load() != 0 || calls.Load() != before || len(o.Snapshot()) != 0 {
				t.Fatal("live workers or results after shutdown")
			}
		})
	}
}

func TestConcurrentSnapshotDuringUpdates(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		member := testMember("original", func(context.Context, M.Socksaddr) (net.Conn, error) {
			if calls.Add(1)%2 == 0 {
				return nil, errors.New("unreachable")
			}
			return responsePipe(noContent, nil), nil
		})
		o := observe(t, ObserverConfig{Mode: Observatory, Destination: "http://check.invalid", Interval: time.Second}, member)
		var readers sync.WaitGroup
		for range 4 {
			readers.Go(func() {
				for range 50 {
					for _, report := range o.Snapshot() {
						if report.Tag != "original" || report.All != 1 || (report.Average > 0) != (report.Failed == 0) {
							t.Errorf("inconsistent snapshot: %+v", report)
							return
						}
					}
					time.Sleep(250 * time.Millisecond)
				}
			})
		}
		readers.Wait()
		if calls.Load() != 13 {
			t.Fatalf("expected 13 ordinary checks, got %d", calls.Load())
		}
	})
}
