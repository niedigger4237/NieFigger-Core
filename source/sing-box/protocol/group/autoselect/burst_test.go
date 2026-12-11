package autoselect

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func TestBurstHappShapeInitialSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var tags []string
		var members []Member
		for i := range 14 {
			tag := fmt.Sprintf("proxy-%d", i+1)
			tags = append(tags, tag)
			var calls atomic.Int32
			members = append(members, testMember(tag, func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
				if calls.Add(1) > 1 {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				if addr.String() != "check.invalid:80" {
					t.Errorf("unexpected target %v", addr)
				}
				time.Sleep(time.Duration(100+10*i) * time.Millisecond)
				return responsePipe(noContent, func(req *http.Request) {
					if req.Method != "HEAD" {
						t.Errorf("burst method %q", req.Method)
					}
				}), nil
			}))
		}
		cfg := ObserverConfig{Mode: BurstObservatory, Destination: "http://check.invalid/generate_204",
			Sampling: 1, Interval: 8 * time.Hour, Timeout: 3 * time.Second}
		o := observe(t, cfg, members...)
		time.Sleep(150 * time.Millisecond)
		synctest.Wait()
		if n := len(o.Snapshot()); n != 6 {
			t.Fatalf("initial probe results should arrive individually, got %d", n)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		reports := o.Snapshot()
		if len(reports) != 14 || reports[0] != observation("proxy-1", 100, 50, 1, 0) || o.plan.validity != 16*time.Hour {
			t.Fatalf("initial window: %+v", reports)
		}
		candidates := append(slices.Clone(tags), "proxy-15", "proxy-16", "proxy-17", "direct")
		p := Policy{Expected: 1, MaxRTT: 3 * time.Second, Baselines: []time.Duration{3 * time.Second}, Tolerance: 1}
		pool, err := LeastLoadPool(candidates, reports, p, nil)
		if err != nil || !slices.Equal(pool, tags) {
			t.Fatalf("Happ pool: %v %v", pool, err)
		}
	})
}

func TestBurstPeriodicCountAndCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		m := testMember("proxy", func(context.Context, M.Socksaddr) (net.Conn, error) {
			calls.Add(1)
			return nil, errors.New("offline")
		})
		cfg := ObserverConfig{Mode: BurstObservatory, Sampling: 3, Interval: 10 * time.Second}
		o := observe(t, cfg, m)
		// Exactly one immediate check plus three per 30s random window.
		time.Sleep(time.Minute - time.Nanosecond)
		synctest.Wait()
		got := o.Snapshot()
		if calls.Load() != 7 || len(got) != 1 || got[0].All != 3 || got[0].Failed != 3 {
			t.Fatalf("calls %d, history %+v", calls.Load(), got)
		}
	})
}

func TestBurstCancelsUnfinishedWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var canceled, active atomic.Int32
		var initial atomic.Bool
		m := testMember("proxy", func(ctx context.Context, _ M.Socksaddr) (net.Conn, error) {
			if !initial.Swap(true) {
				return responsePipe(noContent, nil), nil
			}
			if active.Add(1) != 1 {
				t.Error("overlapping windows")
			}
			defer active.Add(-1)
			<-ctx.Done()
			canceled.Add(1)
			return nil, ctx.Err()
		})
		o := observe(t, ObserverConfig{Mode: BurstObservatory, Destination: "http://check.invalid",
			Sampling: 1, Interval: 10 * time.Second, Timeout: time.Minute}, m)
		time.Sleep(20 * time.Second)
		synctest.Wait()
		got := o.Snapshot()
		if canceled.Load() != 2 || len(got) != 1 || got[0].Failed != 0 {
			t.Fatalf("canceled %d, history at expiry: %+v", canceled.Load(), got)
		}
		time.Sleep(time.Nanosecond)
		if got := o.Snapshot(); len(got) != 0 {
			t.Fatalf("stale results after canceled rounds: %+v", got)
		}
	})
}

func TestBurstExplicitConnectivity(t *testing.T) {
	for _, reachable := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var controls atomic.Int32
			control := testMember("control", func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
				controls.Add(1)
				if addr.String() != "control.invalid:80" {
					t.Errorf("control address %v", addr)
				}
				if !reachable {
					return nil, errors.New("network down")
				}
				return responsePipe(noContent, nil), nil
			})
			var initial atomic.Bool
			member := testMember("member", func(ctx context.Context, addr M.Socksaddr) (net.Conn, error) {
				if addr.String() != "probe.invalid:80" {
					t.Errorf("primary address %v", addr)
				}
				if !initial.Swap(true) {
					return responsePipe(noContent, nil), nil
				}
				return nil, errors.New("probe failed")
			})
			o := observe(t, ObserverConfig{Mode: BurstObservatory, Destination: "http://probe.invalid",
				Connectivity: "http://control.invalid", ConnectivityOutbound: control.Outbound,
				Sampling: 1, Interval: 10 * time.Second}, member)
			time.Sleep(10*time.Second - time.Nanosecond)
			synctest.Wait()
			got := o.Snapshot()
			if controls.Load() != 1 || len(got) != 1 || (got[0].Failed == 1) != reachable {
				t.Fatalf("control reachable=%t, controls=%d, got=%v", reachable, controls.Load(), got)
			}
			time.Sleep(11 * time.Second)
			synctest.Wait()
			if LeastPing([]string{"member"}, o.Snapshot()) != "" {
				t.Fatal("stale success after outage")
			}
		})
	}
}

func TestSampleRingRecomputesAtPartialExpiry(t *testing.T) {
	p := &observationPlan{ObserverConfig: ObserverConfig{Mode: BurstObservatory, Sampling: 3}, validity: time.Minute}
	start := time.Now()
	var w sampleWindow
	for i := range 4 {
		w.put(Sample{At: start.Add(time.Duration(i) * time.Second), RTT: time.Duration(i+1) * time.Millisecond, Failed: i == 2}, 3)
	}
	got := w.get("m", start.Add(61*time.Second), p)
	if got != observation("m", 3, 1, 3, 1) {
		t.Fatalf("ring after wrap: %+v", got)
	}
	got = w.get("m", start.Add(61*time.Second+time.Nanosecond), p)
	if got != observation("m", 4, 2, 2, 1) {
		t.Fatalf("partial expiry: %+v", got)
	}
	if got := w.get("m", start.Add(64*time.Second), p); got.All != 0 {
		t.Fatalf("expired ring: %+v", got)
	}
}
