package wireguard

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
)

func chainOwners(tag string, nodes []adapter.Outbound) int {
	return outbound.ChainOwners(tag, nodes)
}

func (w *Endpoint) pinChainDependencies() {
	w.endpoint.PinChain(outbound.ChainOwnersFromContext(w.ctx, w.Tag()))
}
