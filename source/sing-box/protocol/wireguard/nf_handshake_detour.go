package wireguard

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

func (w *Endpoint) detourOptions(o option.WireGuardEndpointOptions) (*wireguard.HandshakeDetour, error) {
	h := o.NFHandshakeDetour
	if h == nil {
		return nil, nil
	}
	if h.Helper == "" || strings.TrimSpace(h.Helper) != h.Helper || h.Helper == w.Tag() || o.Detour != "" || o.NFChainCounter != "" {
		return nil, errors.New("nf_handshake_detour: separate MASQUE helper tag required, no permanent detour")
	}
	if h.OnFailure != "" && h.OnFailure != "stop" {
		return nil, errors.New("nf_handshake_detour: only on_failure=stop supported")
	}
	timeout := time.Duration(h.Timeout)
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	w.hdHelper = h.Helper
	return &wireguard.HandshakeDetour{Timeout: timeout, ProbeDNS: h.ProbeDNS, Helper: func(ctx context.Context, dest M.Socksaddr) (net.PacketConn, error) {
		helper, err := w.resolveHelper()
		if err != nil {
			return nil, err
		}
		return helper.ListenPacket(ctx, dest)
	}}, nil
}

// This is a temporary socket lease, not a permanent chain owner. Validate
// before startup and again at acquisition, after all outbounds' PostStart.
func (w *Endpoint) resolveHelper() (adapter.Outbound, error) {
	m := service.FromContext[adapter.OutboundManager](w.ctx)
	if m == nil {
		return nil, errors.New("nf_handshake_detour: no outbound manager")
	}
	o, found := m.Outbound(w.hdHelper)
	h, ok := o.(interface{ NFHandshakeHelper() bool })
	if !found || !ok || o.Type() != C.TypeMASQUE || !h.NFHandshakeHelper() || len(o.Dependencies()) != 0 {
		return nil, errors.New("nf_handshake_detour: direct static MASQUE CONNECT-IP H2 or H3 helper with IPv4 required")
	}
	if outbound.ChainOwnersFromContext(w.ctx, w.Tag()) != 0 {
		return nil, errors.New("nf_handshake_detour: cannot be a Proxy Chain dependency")
	}
	return o, nil
}
