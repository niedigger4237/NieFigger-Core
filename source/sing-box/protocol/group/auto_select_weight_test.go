package group

import (
	"context"
	"encoding/json"
	"github.com/sagernet/sing-box/option"
	"math/rand/v2"
	"sync"
	"testing"
)

func TestWeightLimits(t *testing.T) {
	type W = option.AutoSelectWeight
	o := autoOptions(weightedRandom)
	for _, ws := range [][]W{nil, {}, {{Tag: "edge-A"}}, {{Tag: "edge-A", Weight: -1}}, {{Tag: "a", Weight: 1}}, {{Tag: "edge-A", Weight: 1}, {Tag: "edge-A", Weight: 2}}, {{Tag: "edge-B", Weight: 1000001}}, {{Tag: "edge-B", Weight: 1 << 62}}} {
		o.Weights = ws
		if _, err := newAutoSelectPlan("auto", o); err == nil {
			t.Fatal(ws)
		}
	}
	if json.Unmarshal([]byte(`{"weights":[{"weight":1.5}]}`), &o) == nil {
		t.Fatal("fraction")
	}
	o.Weights = []W{{Tag: "edge-A", Weight: 1000000}}
	p, err := newAutoSelectPlan("auto", o)
	if err != nil || p.weights["edge-B"] != 1 {
		t.Fatal(err)
	}
	o.Strategy = random
	if _, err := newAutoSelectPlan("auto", o); err == nil {
		t.Fatal("ignored weights")
	}
	o.Strategy = weightedRandom
	o.Weights = nil
	tags := map[string]bool{}
	for i := range 1001 {
		tag := string(rune(100 + i))
		tags[tag] = true
		o.Weights = append(o.Weights, W{Tag: tag, Weight: 1000000})
		_, err := validateWeights(o, tags)
		if (err != nil) != (i == 1000) {
			t.Fatal(i, err)
		}
	}
}

func TestSmoothAndDraw(t *testing.T) {
	p := []string{"a", "b", "c"}
	w := map[string]int64{"a": 5, "b": 2, "c": 1}
	var r smoothRotation
	var seq string
	rng := rand.New(rand.NewPCG(12, 42))
	var counts [3]int
	for range 8 {
		seq += p[r.pick(p, w)]
	}
	if seq != "abaacaba" {
		t.Fatal(seq)
	}
	for range 80000 {
		counts[pickWeighted(p, w, rng.Int64N)]++
	}
	t.Log(counts)
	for i, n := range []int{50000, 20000, 10000} {
		if counts[i] < n-800 || counts[i] > n+800 {
			t.Fatal(counts)
		}
	}
	for i := range 8 {
		if p[pickWeighted(p, w, func(int64) int64 { return int64(i) })] != "aaaaabbc"[i:i+1] {
			t.Fatal(i)
		}
	}
	r.pick(p, w)
	if r.pick(p[1:], w) != 0 || r.pick(p, w) != 0 {
		t.Fatal("generation")
	}
}

func TestWeightedLifecycle(t *testing.T) {
	for _, strategy := range []string{weightedRoundRobin, weightedRandom} {
		o := autoOptions(strategy)
		o.Weights = []option.AutoSelectWeight{{Tag: "edge-A", Weight: 1}}
		g, scope := startAuto(t, t.Context(), autoManager(), o)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := g.SelectForConnection(ctx, "tcp"); err != context.Canceled {
			t.Fatal(err)
		}
		for _, want := range []string{"a", "b"} {
			g.Status()
			u, e := g.SelectForConnection(t.Context(), "udp")
			if e != nil || u.Tag() != "a" {
				t.Fatal(e)
			}
			m, e := g.SelectForConnection(t.Context(), "tcp")
			if e != nil || strategy == weightedRoundRobin && m.Tag() != want {
				t.Fatal(e)
			}
		}
		var wg sync.WaitGroup
		for range 200 {
			wg.Go(func() {
				if _, err := g.SelectForConnection(t.Context(), "tcp"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		scope.Close()
		if _, err := g.SelectForConnection(t.Context(), "tcp"); err == nil {
			t.Fatal("closed")
		}
	}
}
