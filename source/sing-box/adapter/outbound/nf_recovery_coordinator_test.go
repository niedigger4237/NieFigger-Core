package outbound

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func nfRecoveryCoordinatorHooks(calls *int) RecoveryProgressHooks {
	return RecoveryProgressHooks{
		Start: func(context.Context, adapter.Outbound) (bool, error) { *calls++; return true, nil },
		Poll: func(context.Context, adapter.Outbound) (bool, error) { return true, nil },
		IsObserver: func(adapter.Outbound) bool { return false },
		ResetRouter: func(context.Context) error { return nil },
		Observe: func(context.Context, adapter.Outbound) error { return nil },
	}
}

func TestNFRecoveryGraphCoordinatorBusyAndReplacement(t *testing.T) {
	m, _ := nfRecoverySnapshotManagers(t)
	c := NewRecoveryCoordinator(t.Context())
	defer c.Close()
	id, err := c.Begin()
	if err != nil { t.Fatal(err) }
	calls := 0
	hooks := nfRecoveryCoordinatorHooks(&calls)
	m.startAccess.Lock()
	_, err = c.TryAdvance(id, m, hooks)
	m.startAccess.Unlock()
	if !errors.Is(err, ErrRecoveryGraphBusy) || calls != 0 { t.Fatal("busy manager advanced") }
	if result, err := c.TryAdvance(id, m, hooks); err != nil || result.Prepared != 2 || calls != 2 {
		t.Fatalf("first advance: %+v %v", result, err)
	}
	if result, err := c.TryAdvance(id, m, hooks); err != nil || result.Prepared != 0 || calls != 2 {
		t.Fatalf("unchanged graph replay: %+v %v", result, err)
	}
	if err := m.Create(t.Context(), nil, nil, "consumer", "fake", []string{"underlay"}); err != nil { t.Fatal(err) }
	if _, err := c.TryAdvance(id, m, hooks); !errors.Is(err, ErrRecoveryTopologyChanged) || calls != 2 {
		t.Fatal("replacement inherited previous generation")
	}
	next, err := c.Begin()
	if err != nil || next <= id { t.Fatal("new generation unavailable") }
	if _, err := c.TryAdvance(id, m, hooks); !errors.Is(err, context.Canceled) { t.Fatal("old generation admitted") }
	if _, err := c.TryAdvance(next, m, hooks); err != nil || calls != 4 { t.Fatal("new generation failed") }
	c.Close()
	if _, err := c.TryAdvance(next, m, hooks); !errors.Is(err, context.Canceled) { t.Fatal("closed owner admitted") }
}

func TestNFRecoveryGraphProgressTopologyMetadata(t *testing.T) {
	base := nfRecoveryNode("base")
	child := &nfRecoveryGraphNode{tag: "child", deps: []string{"base"}}
	g, err := NewRecoveryGraph([]adapter.Outbound{base, child})
	if err != nil { t.Fatal(err) }
	p := NewRecoveryProgress(t.Context())
	calls := 0
	h := nfRecoveryCoordinatorHooks(&calls)
	if _, err := p.Pass(g, h); err != nil { t.Fatal(err) }
	// Same instances, changed dependency metadata.
	child.deps = nil
	changed, err := NewRecoveryGraph([]adapter.Outbound{base, child})
	if err != nil { t.Fatal(err) }
	if _, err := p.Pass(changed, h); !errors.Is(err, ErrRecoveryTopologyChanged) || calls != 2 {
		t.Fatal("metadata mutation inherited old progress")
	}
}
