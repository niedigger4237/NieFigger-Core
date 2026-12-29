package outbound

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNFRecoveryGraphAffected(t *testing.T) {
	underlay := nfRecoveryNode("underlay")
	left := nfRecoveryNode("left", "underlay")
	right := nfRecoveryNode("right", "underlay")
	group := nfRecoveryNode("group", "left", "right")
	unrelated := nfRecoveryNode("unrelated")
	graph, err := NewRecoveryGraph([]adapter.Outbound{group, left, unrelated, right, underlay})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		changed []string
		want []adapter.Outbound
	}{
		{"diamond", []string{"underlay", "left", "underlay"}, []adapter.Outbound{underlay, left, right, group}},
		{"leaf", []string{"left"}, []adapter.Outbound{left, group}},
		{"unrelated", []string{"unrelated"}, []adapter.Outbound{unrelated}},
		{"empty", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := graph.Affected(tc.changed)
			if err != nil || !slices.Equal(got, tc.want) {
				t.Fatalf("unexpected affected plan: %v, err=%v", got, err)
			}
		})
	}
	if got, err := graph.Affected([]string{"underlay", "missing"}); err == nil || len(got) != 0 {
		t.Fatal("invalid changed set produced a plan")
	}
}

func TestNFRecoveryGraphFrozenSnapshot(t *testing.T) {
	base := nfRecoveryNode("base")
	child := &nfRecoveryGraphNode{tag: "child", deps: []string{"base"}}
	nodes := []adapter.Outbound{child, base}
	graph, err := NewRecoveryGraph(nodes)
	if err != nil {
		t.Fatal(err)
	}
	child.deps[0] = "missing"
	nodes[0] = nfRecoveryNode("replacement")
	all := graph.All()
	if !slices.Equal(all, []adapter.Outbound{base, child}) {
		t.Fatal("snapshot lost original instance identity")
	}
	all[0] = nil
	got, err := graph.Affected([]string{"base"})
	if err != nil || !slices.Equal(got, []adapter.Outbound{base, child}) {
		t.Fatal("snapshot was mutated")
	}
}

func TestNFRecoveryGraphSnapshotInvalid(t *testing.T) {
	for _, nodes := range [][]adapter.Outbound{
		{nil},
		{nfRecoveryNode("a", "missing")},
		{nfRecoveryNode("a", "b"), nfRecoveryNode("b", "a")},
		{nfRecoveryNode("a"), nfRecoveryNode("a")},
	} {
		if graph, err := NewRecoveryGraph(nodes); err == nil || graph != nil {
			t.Fatal("invalid snapshot accepted")
		}
	}
}

func TestNFRecoveryGraphGenerationLifecycle(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	g := NewRecoveryGenerations(parent)
	defer g.Close()
	first, ctx1, err := g.Begin()
	if err != nil || !g.Current(first) {
		t.Fatal("first generation unavailable")
	}
	second, ctx2, err := g.Begin()
	if err != nil || second <= first || ctx1.Err() != context.Canceled || g.Current(first) || !g.Current(second) || ctx2.Err() != nil {
		t.Fatal("generation supersession failed")
	}
	cancel()
	if ctx2.Err() != context.Canceled || g.Current(second) {
		t.Fatal("parent cancellation not propagated")
	}
	if _, _, err := g.Begin(); !errors.Is(err, context.Canceled) {
		t.Fatal("generation admitted after parent cancellation")
	}
}

func TestNFRecoveryGraphConcurrentGenerations(t *testing.T) {
	g := NewRecoveryGenerations(t.Context())
	defer g.Close()
	type token struct {
		id uint64
		ctx context.Context
		err error
	}
	const count = 32
	results := make(chan token, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, ctx, err := g.Begin()
			results <- token{id, ctx, err}
		}()
	}
	wg.Wait()
	close(results)
	seen := make(map[uint64]bool)
	var latest context.Context
	for item := range results {
		if item.err != nil || seen[item.id] || item.id == 0 {
			t.Fatal("invalid or duplicate generation")
		}
		seen[item.id] = true
		if item.id == count {
			latest = item.ctx
			if item.ctx.Err() != nil || !g.Current(item.id) {
				t.Fatal("latest token canceled")
			}
		} else if item.ctx.Err() != context.Canceled || g.Current(item.id) {
			t.Fatal("stale token still current")
		}
	}
	if len(seen) != count || latest == nil {
		t.Fatal("missing generation")
	}
	g.Close()
	if latest.Err() != context.Canceled || g.Current(count) {
		t.Fatal("close did not invalidate token")
	}
	if _, _, err := g.Begin(); !errors.Is(err, context.Canceled) {
		t.Fatal("closed lifetime reopened")
	}
}
