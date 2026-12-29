package outbound

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// Conservatively retain every potential lower hop, including alternate
// members of a detoured group. Membership alone is not a detour. Dynamic
// callers are independently protected by their actual TCP/UDP sockets.
func ChainOwners(tag string, nodes []adapter.Outbound) int {
	byTag := make(map[string]adapter.Outbound, len(nodes))
	for _, node := range nodes {
		byTag[node.Tag()] = node
	}
	owners := 0
	for _, node := range nodes {
		switch node.Type() {
		case C.TypeSelector, C.TypeURLTest, C.TypeAutoSelect:
			continue
		}
		seen := make(map[string]bool)
		queue := append([]string(nil), node.Dependencies()...)
		for len(queue) > 0 {
			dep := queue[0]
			queue = queue[1:]
			if dep == tag || byTag[dep] == nil {
				owners++
				break
			}
			if !seen[dep] {
				seen[dep] = true
				queue = append(queue, byTag[dep].Dependencies()...)
			}
		}
	}
	return owners
}

func ChainOwnersFromContext(ctx context.Context, tag string) int {
	out := service.FromContext[adapter.OutboundManager](ctx)
	ep := service.FromContext[adapter.EndpointManager](ctx)
	if out == nil || ep == nil {
		return 1
	}
	nodes := out.Outbounds()
	for _, e := range ep.Endpoints() {
		nodes = append(nodes, e)
	}
	return ChainOwners(tag, nodes)
}
