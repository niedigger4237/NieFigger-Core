package outbound

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func TestNFRecoveryGraphProgressNoReplay(t *testing.T) {
	g := nfRecoveryPhaseGraph(t)
	p := NewRecoveryProgress(t.Context())
	starts, polls, observed := map[string]int{}, map[string]int{}, map[string]int{}
	baseReady := false
	resets := 0
	h := RecoveryProgressHooks{
		Start: func(_ context.Context, node adapter.Outbound) (bool, error) {
			starts[node.Tag()]++
			return node.Tag() != "base", nil
		},
		Poll: func(_ context.Context, node adapter.Outbound) (bool, error) {
			polls[node.Tag()]++
			return baseReady, nil
		},
		IsObserver: func(node adapter.Outbound) bool { return node.Tag() == "group" || node.Tag() == "other-group" },
		ResetRouter: func(context.Context) error { resets++; return nil },
		Observe: func(_ context.Context, node adapter.Outbound) error {
			observed[node.Tag()]++
			return nil
		},
	}
	first, err := p.Pass(g, h)
	if err != nil || first != (RecoveryPhaseResult{Prepared: 2, Deferred: 4, Observed: 1, RouterReset: true}) {
		t.Fatalf("first=%+v err=%v", first, err)
	}
	wait, err := p.Pass(g, h)
	if err != nil || wait != (RecoveryPhaseResult{Deferred: 4}) || polls["base"] != 1 {
		t.Fatalf("wait=%+v err=%v", wait, err)
	}
	baseReady = true
	last, err := p.Pass(g, h)
	if err != nil || last != (RecoveryPhaseResult{Prepared: 4, Observed: 1, RouterReset: true}) {
		t.Fatalf("last=%+v err=%v", last, err)
	}
	done, err := p.Pass(g, h)
	if err != nil || done != (RecoveryPhaseResult{}) || resets != 2 || len(starts) != 6 || polls["base"] != 2 {
		t.Fatalf("done=%+v err=%v starts=%v polls=%v", done, err, starts, polls)
	}
	for _, count := range starts {
		if count != 1 { t.Fatal("native work replayed") }
	}
	if observed["group"] != 1 || observed["other-group"] != 1 {
		t.Fatal("observers replayed or lost")
	}
}

func TestNFRecoveryGraphProgressCanceledAndFailed(t *testing.T) {
	for _, canceled := range []bool{false, true} {
		g := nfRecoveryPhaseGraph(t)
		ctx, cancel := context.WithCancel(t.Context())
		p := NewRecoveryProgress(ctx)
		calls := 0
		want := errors.New("native prepare failed")
		if canceled { want = context.Canceled }
		h := RecoveryProgressHooks{
			Start: func(context.Context, adapter.Outbound) (bool, error) {
				calls++
				if canceled { cancel(); return true, nil }
				return false, want
			},
			Poll: func(context.Context, adapter.Outbound) (bool, error) { t.Error("unexpected poll"); return false, nil },
			IsObserver: func(adapter.Outbound) bool { return true },
			ResetRouter: func(context.Context) error { t.Error("unexpected router reset"); return nil },
			Observe: func(context.Context, adapter.Outbound) error { t.Error("unexpected observer"); return nil },
		}
		for i := 0; i < 2; i++ {
			if _, err := p.Pass(g, h); !errors.Is(err, want) {
				t.Fatalf("pass %d: %v", i, err)
			}
		}
		cancel()
		if calls != 1 { t.Fatal("failed generation replayed") }
	}
}
