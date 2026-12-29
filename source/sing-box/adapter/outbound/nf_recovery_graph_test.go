package outbound

import (
	"slices"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

// These nodes exercise the existing startup sorter, not transport recovery.
// Embedded methods are deliberately unused: sorting must not dial or start.
type nfRecoveryGraphNode struct {
	adapter.Outbound
	tag string
	deps []string
}

func (n *nfRecoveryGraphNode) Tag() string { return n.tag }
func (n *nfRecoveryGraphNode) Dependencies() []string { return n.deps }

func nfRecoveryNode(tag string, deps ...string) adapter.Outbound {
	return &nfRecoveryGraphNode{tag: tag, deps: deps}
}

func TestNFRecoveryGraphSharedDependency(t *testing.T) {
	// Two paths share an underlay and converge at a group. Exercise all
	// declaration orders; dependencies must precede consumers in every case.
	nodes := []adapter.Outbound{
		nfRecoveryNode("group", "left", "right"),
		nfRecoveryNode("left", "underlay"),
		nfRecoveryNode("right", "underlay"),
		nfRecoveryNode("underlay"),
	}
	permutations := 0
	var visit func(int)
	visit = func(i int) {
		if i < len(nodes) {
			for j := i; j < len(nodes); j++ {
				nodes[i], nodes[j] = nodes[j], nodes[i]
				visit(i + 1)
				nodes[i], nodes[j] = nodes[j], nodes[i]
			}
			return
		}
		permutations++
		input := slices.Clone(nodes)
		ordered, err := sortOutbounds(nodes)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(input, nodes) {
			t.Fatal("sort mutated the input snapshot")
		}
		if len(ordered) != len(nodes) {
			t.Fatalf("unexpected graph size: %d", len(ordered))
		}
		seen := make(map[string]bool)
		for _, node := range ordered {
			if seen[node.Tag()] {
				t.Fatalf("duplicate visit: %s", node.Tag())
			}
			for _, dep := range node.Dependencies() {
				if !seen[dep] {
					t.Fatalf("%s visited before dependency %s", node.Tag(), dep)
				}
			}
			seen[node.Tag()] = true
		}
	}
	visit(0)
	if permutations != 24 {
		t.Fatalf("tested %d permutations, want 24", permutations)
	}
}

func TestNFRecoveryGraphInvalid(t *testing.T) {
	tests := []struct {
		name string
		nodes []adapter.Outbound
		want string
	}{
		{"missing", []adapter.Outbound{nfRecoveryNode("a", "missing")}, "dependency[missing] not found"},
		{"self-cycle", []adapter.Outbound{nfRecoveryNode("a", "a")}, "circular outbound dependency"},
		{"multi-cycle", []adapter.Outbound{nfRecoveryNode("a", "b"), nfRecoveryNode("b", "c"), nfRecoveryNode("c", "a"), nfRecoveryNode("independent")}, "circular outbound dependency"},
		{"duplicate", []adapter.Outbound{nfRecoveryNode("a"), nfRecoveryNode("a")}, "duplicate outbound tag"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ordered, err := sortOutbounds(tt.nodes)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("expected %q, got %v", tt.want, err)
			}
			if len(ordered) != 0 {
				t.Fatal("invalid graph returned a partial recovery order")
			}
		})
	}
}
