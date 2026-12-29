package outbound

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

func nfRecoveryPhaseGraph(t *testing.T) *RecoveryGraph {
	t.Helper()
	g, err := NewRecoveryGraph([]adapter.Outbound{
		nfRecoveryNode("group", "left", "right"),
		nfRecoveryNode("left", "base"),
		nfRecoveryNode("right", "base"),
		nfRecoveryNode("base"),
		nfRecoveryNode("independent"),
		nfRecoveryNode("other-group", "independent"),
	})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestNFRecoveryGraphPhaseOrder(t *testing.T) {
	g := nfRecoveryPhaseGraph(t)
	var events []string
	hooks := RecoveryPhaseHooks{
		Prepare: func(_ context.Context, node adapter.Outbound) (bool, error) {
			events = append(events, node.Tag())
			return true, nil
		},
		ResetRouter: func(context.Context) error {
			events = append(events, "dns")
			return nil
		},
		IsObserver: func(node adapter.Outbound) bool { return node.Tag() == "group" || node.Tag() == "other-group" },
		Observe: func(_ context.Context, node adapter.Outbound) error {
			events = append(events, "observe:"+node.Tag())
			return nil
		},
	}
	result, err := g.RunPhases(t.Context(), false, []string{"base", "left", "base"}, hooks)
	if err != nil || result != (RecoveryPhaseResult{Prepared: 4, Observed: 1, RouterReset: true}) ||
		!slices.Equal(events, []string{"base", "left", "right", "group", "dns", "observe:group"}) {
		t.Fatalf("unexpected result: %+v, %v, events=%v", result, err, events)
	}
	events = nil
	result, err = g.RunPhases(t.Context(), false, nil, hooks)
	if err != nil || result != (RecoveryPhaseResult{}) || len(events) != 0 {
		t.Fatal("empty partial plan performed effects")
	}
	if _, err := g.RunPhases(t.Context(), false, []string{"base", "unknown"}, hooks); err == nil || len(events) != 0 {
		t.Fatal("unknown change performed effects")
	}
}

func TestNFRecoveryGraphPhaseDeferred(t *testing.T) {
	g := nfRecoveryPhaseGraph(t)
	var events []string
	result, err := g.RunPhases(t.Context(), true, nil, RecoveryPhaseHooks{
		Prepare: func(_ context.Context, node adapter.Outbound) (bool, error) {
			events = append(events, node.Tag())
			return node.Tag() != "base", nil
		},
		ResetRouter: func(context.Context) error {
			events = append(events, "dns")
			return nil
		},
		IsObserver: func(node adapter.Outbound) bool { return node.Tag() == "group" || node.Tag() == "other-group" },
		Observe: func(_ context.Context, node adapter.Outbound) error {
			events = append(events, "observe:"+node.Tag())
			return nil
		},
	})
	if err != nil || result != (RecoveryPhaseResult{Prepared: 2, Deferred: 4, Observed: 1, RouterReset: true}) {
		t.Fatalf("unexpected result: %+v, %v", result, err)
	}
	if !slices.Equal(events, []string{"base", "independent", "other-group", "dns", "observe:other-group"}) {
		t.Fatalf("blocked consumer executed or independent path skipped: %v", events)
	}
}

func TestNFRecoveryGraphPhaseCancellation(t *testing.T) {
	g := nfRecoveryPhaseGraph(t)
	for _, boundary := range []string{"prepare", "router", "observer"} {
		t.Run(boundary, func(t *testing.T) {
			generations := NewRecoveryGenerations(t.Context())
			defer generations.Close()
			_, ctx, err := generations.Begin()
			if err != nil {
				t.Fatal(err)
			}
			var prepares, resets, observers int
			supersede := func() {
				if _, _, err := generations.Begin(); err != nil {
					t.Error(err)
				}
			}
			_, err = g.RunPhases(ctx, true, nil, RecoveryPhaseHooks{
				Prepare: func(context.Context, adapter.Outbound) (bool, error) {
					prepares++
					if boundary == "prepare" {
						supersede()
					}
					return true, nil
				},
				ResetRouter: func(context.Context) error {
					resets++
					if boundary == "router" {
						supersede()
					}
					return nil
				},
				IsObserver: func(node adapter.Outbound) bool { return node.Tag() == "group" || node.Tag() == "other-group" },
				Observe: func(context.Context, adapter.Outbound) error {
					observers++
					if boundary == "observer" {
						supersede()
					}
					return nil
				},
			})
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected canceled generation, got %v", err)
			}
			switch boundary {
			case "prepare":
				if prepares != 1 || resets != 0 || observers != 0 {
					t.Fatal("stale prepare escaped")
				}
			case "router":
				if prepares != 6 || resets != 1 || observers != 0 {
					t.Fatal("stale observer escaped")
				}
			case "observer":
				if prepares != 6 || resets != 1 || observers != 1 {
					t.Fatal("stale second observer escaped")
				}
			}
		})
	}
}

func TestNFRecoveryGraphPhaseError(t *testing.T) {
	g := nfRecoveryPhaseGraph(t)
	want := errors.New("local preparation failed")
	calls := 0
	_, err := g.RunPhases(t.Context(), true, nil, RecoveryPhaseHooks{
		Prepare: func(context.Context, adapter.Outbound) (bool, error) {
			calls++
			return false, want
		},
		ResetRouter: func(context.Context) error { t.Error("router executed after failure"); return nil },
		IsObserver: func(adapter.Outbound) bool { return true },
		Observe: func(context.Context, adapter.Outbound) error { t.Error("observer executed after failure"); return nil },
	})
	if !errors.Is(err, want) || calls != 1 {
		t.Fatal("preparation error not propagated")
	}
}
