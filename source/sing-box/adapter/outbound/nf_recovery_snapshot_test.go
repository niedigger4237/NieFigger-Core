package outbound

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/log"
)

type nfRecoverySnapshotEndpoint struct {
	adapter.Endpoint
	tag string
	deps []string
}

func (n *nfRecoverySnapshotEndpoint) Tag() string { return n.tag }
func (n *nfRecoverySnapshotEndpoint) Dependencies() []string { return n.deps }

type nfRecoverySnapshotEndpointRegistry struct {
	adapter.EndpointRegistry
}

func (nfRecoverySnapshotEndpointRegistry) Create(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag, _ string, options any) (adapter.Endpoint, error) {
	return &nfRecoverySnapshotEndpoint{tag: tag, deps: options.([]string)}, nil
}

type nfRecoverySnapshotRegistry struct {
	adapter.OutboundRegistry
}

func (nfRecoverySnapshotRegistry) CreateOutbound(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag, _ string, options any) (adapter.Outbound, error) {
	return nfRecoveryNode(tag, options.([]string)...), nil
}

func nfRecoverySnapshotManagers(t *testing.T) (*Manager, *endpoint.Manager) {
	t.Helper()
	ep := endpoint.NewManager(nfRecoverySnapshotEndpointRegistry{})
	m := NewManager(nfRecoverySnapshotRegistry{}, ep, "")
	if err := ep.Create(t.Context(), nil, nil, "underlay", "fake", []string(nil)); err != nil {
		t.Fatal(err)
	}
	if err := m.Create(t.Context(), nil, nil, "consumer", "fake", []string{"underlay"}); err != nil {
		t.Fatal(err)
	}
	return m, ep
}

func TestNFRecoveryGraphManagerSnapshot(t *testing.T) {
	m, ep := nfRecoverySnapshotManagers(t)
	first, err := m.RecoveryGraphSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	underlay, _ := ep.Get("underlay")
	consumer, _ := m.Outbound("consumer")
	want := []adapter.Outbound{underlay, consumer}
	if !slices.Equal(first.All(), want) {
		t.Fatal("snapshot must contain original endpoint and outbound in dependency order")
	}
	// Public list access must not let callers overwrite manager state.
	m.Outbounds()[0] = nil
	ep.Endpoints()[0] = nil
	second, err := m.RecoveryGraphSnapshot()
	if err != nil || !slices.Equal(second.All(), want) {
		t.Fatal("manager list was externally mutated")
	}
	if err := m.Create(t.Context(), nil, nil, "consumer", "fake", []string{"underlay"}); err != nil {
		t.Fatal(err)
	}
	replacement, _ := m.Outbound("consumer")
	third, err := m.RecoveryGraphSnapshot()
	if err != nil || replacement == consumer || !slices.Equal(third.All(), []adapter.Outbound{underlay, replacement}) {
		t.Fatal("new snapshot did not capture replacement identity")
	}
	if !slices.Equal(first.All(), want) {
		t.Fatal("existing snapshot unexpectedly changed")
	}
}

func TestNFRecoveryGraphManagerSnapshotInvalid(t *testing.T) {
	m, ep := nfRecoverySnapshotManagers(t)
	if err := ep.Create(t.Context(), nil, nil, "consumer", "fake", []string(nil)); err != nil {
		t.Fatal(err)
	}
	if graph, err := m.RecoveryGraphSnapshot(); err == nil || graph != nil {
		t.Fatal("duplicate tag across managers accepted")
	}
}

func TestNFRecoveryGraphManagerSnapshotConcurrent(t *testing.T) {
	m, _ := nfRecoverySnapshotManagers(t)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			if err := m.Create(t.Context(), nil, nil, "consumer", "fake", []string{"underlay"}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			graph, err := m.RecoveryGraphSnapshot()
			if err != nil {
				t.Error(err)
				return
			}
			all := graph.All()
			if len(all) != 2 || all[0].Tag() != "underlay" || all[1].Tag() != "consumer" {
				t.Error("inconsistent topology")
				return
			}
		}
	}()
	wg.Wait()
}

func TestNFRecoveryGraphManagerSnapshotCanceled(t *testing.T) {
	m, _ := nfRecoverySnapshotManagers(t)
	ctx, cancel := context.WithCancel(t.Context())
	m.scope = adapter.NewScope(ctx, nil)
	cancel()
	if graph, err := m.RecoveryGraphSnapshot(); !errors.Is(err, context.Canceled) || graph != nil {
		t.Fatal("snapshot admitted after manager scope cancellation")
	}
}
