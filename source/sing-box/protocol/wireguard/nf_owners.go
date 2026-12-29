package wireguard

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"
)

// Conservatively retain every potential lower hop, including alternate
// members of a detoured group. Membership alone is not a detour. Dynamic
// callers are independently protected by their actual TCP/UDP sockets.
func chainOwners(tag string, nodes []adapter.Outbound) int {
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

func (w *Endpoint) pinChainDependencies() {
	out := service.FromContext[adapter.OutboundManager](w.ctx)
	ep := service.FromContext[adapter.EndpointManager](w.ctx)
	if out == nil || ep == nil {
		w.endpoint.PinChain(1)
		return
	}
	nodes := out.Outbounds()
	for _, e := range ep.Endpoints() {
		nodes = append(nodes, e)
	}
	w.endpoint.PinChain(chainOwners(w.Tag(), nodes))
}
