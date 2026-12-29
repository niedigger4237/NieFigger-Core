package outbound

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/logger"
)

type nfRecoveryLeaseNode struct {
	adapter.Outbound
	tag string
	closed chan struct{}
}

func (n *nfRecoveryLeaseNode) Tag() string { return n.tag }
func (n *nfRecoveryLeaseNode) Type() string { return "fake" }
func (n *nfRecoveryLeaseNode) Dependencies() []string { return nil }
func (n *nfRecoveryLeaseNode) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			close(n.closed)
			return nil
		})
	}
	return nil
}

type nfRecoveryLeaseRegistry struct {
	adapter.OutboundRegistry
}

func (nfRecoveryLeaseRegistry) CreateOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag, _ string, _ any) (adapter.Outbound, error) {
	return &nfRecoveryLeaseNode{tag: tag, closed: make(chan struct{})}, nil
}

func nfRecoveryLeaseManager(t *testing.T) (*Manager, *nfRecoveryLeaseNode) {
	t.Helper()
	_, ep := nfRecoverySnapshotManagers(t)
	m := NewManager(nfRecoveryLeaseRegistry{}, ep, "")
	scope := adapter.NewScope(t.Context(), logger.NOP())
	t.Cleanup(func() {
		if err := scope.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := m.Start(adapter.StartStateInitialize, scope); err != nil {
		t.Fatal(err)
	}
	if err := m.Create(t.Context(), nil, nil, "consumer", "fake", nil); err != nil {
		t.Fatal(err)
	}
	node, _ := m.Outbound("consumer")
	return m, node.(*nfRecoveryLeaseNode)
}

func TestNFRecoveryGraphLeaseBusyAndCanceled(t *testing.T) {
	m, _ := nfRecoverySnapshotManagers(t)
	m.startAccess.Lock()
	called := false
	visit := func(*RecoveryGraph) error {
		called = true
		return nil
	}
	err := m.TryWithRecoveryGraph(t.Context(), visit)
	m.startAccess.Unlock()
	if !errors.Is(err, ErrRecoveryGraphBusy) || called {
		t.Fatal("busy lease admitted visitor")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.TryWithRecoveryGraph(ctx, visit); !errors.Is(err, context.Canceled) || called {
		t.Fatal("canceled lease admitted visitor")
	}
	if err := m.TryWithRecoveryGraph(t.Context(), nil); err == nil {
		t.Fatal("nil visitor accepted")
	}
	want := errors.New("visitor failure")
	if err := m.TryWithRecoveryGraph(t.Context(), func(*RecoveryGraph) error { return want }); !errors.Is(err, want) {
		t.Fatal("visitor error lost")
	}
	if err := m.TryWithRecoveryGraph(t.Context(), visit); err != nil || !called {
		t.Fatal("lease was not released after visitor failure")
	}
}

func TestNFRecoveryGraphLeaseProtectsLifecycle(t *testing.T) {
	for _, operation := range []string{"replace", "remove"} {
		t.Run(operation, func(t *testing.T) {
			m, original := nfRecoveryLeaseManager(t)
			mutationStarted := make(chan struct{})
			mutationDone := make(chan error, 1)
			err := m.TryWithRecoveryGraph(t.Context(), func(graph *RecoveryGraph) error {
				current, found := m.Outbound("consumer")
				if !found || current != original || !slices.Contains(graph.All(), adapter.Outbound(original)) {
					t.Error("lease did not retain original instance")
				}
				if m.startAccess.TryLock() {
					m.startAccess.Unlock()
					t.Error("lease did not own mutation lock")
				}
				go func() {
					close(mutationStarted)
					if operation == "replace" {
						mutationDone <- m.Create(t.Context(), nil, nil, "consumer", "fake", nil)
					} else {
						mutationDone <- m.Remove("consumer")
					}
				}()
				<-mutationStarted
				select {
				case <-original.closed:
					t.Error("transport closed during lease")
				default:
				}
				if current, _ := m.Outbound("consumer"); current != original {
					t.Error("transport changed during lease")
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-mutationDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("mutation did not resume after lease")
			}
			select {
			case <-original.closed:
			default:
				t.Fatal("old lifecycle was not closed by mutation")
			}
			current, found := m.Outbound("consumer")
			if operation == "replace" && (!found || current == original) {
				t.Fatal("replacement not published")
			}
			if operation == "remove" && found {
				t.Fatal("removed transport still registered")
			}
		})
	}
}
