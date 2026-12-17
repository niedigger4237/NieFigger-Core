package outbound

import (
	"fmt"
	"slices"

	"github.com/sagernet/sing-box/adapter"
)

// RecoveryGraph is a frozen view of registered outbound/endpoint dependencies.
// Construct it from a lifetime-stable snapshot. It does not own the transports,
// discover nested private children, resolve detours, or perform any I/O.
type RecoveryGraph struct {
	ordered []*recoveryGraphNode
	byTag map[string]*recoveryGraphNode
}

type recoveryGraphNode struct {
	adapter.Outbound
	tag string
	deps []string
}

func (n *recoveryGraphNode) Tag() string { return n.tag }
func (n *recoveryGraphNode) Dependencies() []string { return n.deps }

// NewRecoveryGraph validates the same registered topology as startup.
// Copy metadata so subsequent edits cannot change the plan.
func NewRecoveryGraph(nodes []adapter.Outbound) (*RecoveryGraph, error) {
	graph := &RecoveryGraph{byTag: make(map[string]*recoveryGraphNode, len(nodes))}
	frozen := make([]adapter.Outbound, 0, len(nodes))
	for _, node := range nodes {
		if node == nil {
			return nil, fmt.Errorf("nil recovery graph node")
		}
		snapshot := &recoveryGraphNode{Outbound: node, tag: node.Tag(), deps: slices.Clone(node.Dependencies())}
		frozen = append(frozen, snapshot)
		graph.byTag[snapshot.tag] = snapshot
	}
	ordered, err := sortOutbounds(frozen)
	if err != nil {
		return nil, err
	}
	for _, node := range ordered {
		graph.ordered = append(graph.ordered, node.(*recoveryGraphNode))
	}
	return graph, nil
}

// All returns a fresh dependency-first list of original transport instances.
func (g *RecoveryGraph) All() []adapter.Outbound {
	result := make([]adapter.Outbound, 0, len(g.ordered))
	for _, node := range g.ordered {
		result = append(result, node.Outbound)
	}
	return result
}

// Affected returns the changed registered nodes and their transitive consumers.
// Healthy prerequisites of a changed consumer are not reset. An empty change
// set is a no-op, not a request to reset everything. Unknown tags fail closed.
func (g *RecoveryGraph) Affected(changed []string) ([]adapter.Outbound, error) {
	affected := make(map[string]bool, len(changed))
	for _, tag := range changed {
		if _, ok := g.byTag[tag]; !ok {
			return nil, fmt.Errorf("unknown recovery graph tag: %q", tag)
		}
		affected[tag] = true
	}
	result := make([]adapter.Outbound, 0)
	for _, node := range g.ordered {
		if !affected[node.tag] {
			for _, dep := range node.deps {
				if affected[dep] {
					affected[node.tag] = true
					break
				}
			}
		}
		if affected[node.tag] {
			result = append(result, node.Outbound)
		}
	}
	return result, nil
}
