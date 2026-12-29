package group

import (
	"context"
	"errors"
	"hash/fnv"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Only opt-in groups participate in per-connection routing. The classic
// URLTest must keep its concrete type and speculative routing behavior.
type balancedURLTest struct{ *URLTest }

var _ adapter.PerConnectionGroup = (*balancedURLTest)(nil)

type urlBalance struct {
	sticky    bool
	withPort  bool
	tolerance *uint16
	tcp, udp  atomic.Uint64
}

func configureBalance(s *URLTest, o option.URLTestOutboundOptions) (adapter.Outbound, error) {
	switch o.NFSelection {
	case "", "fastest":
		if o.NFPoolTolerance != nil || o.NFStickyHash != "" {
			return nil, errors.New("URLTest pool options require nf_selection round_robin or sticky")
		}
		return s, nil
	case "round_robin", "sticky":
	default:
		return nil, errors.New("unknown URLTest nf_selection")
	}
	if o.InterruptExistConnections {
		return nil, errors.New("balanced URLTest cannot interrupt existing connections")
	}
	if o.NFStickyHash != "" && (o.NFSelection != "sticky" || (o.NFStickyHash != "host" && o.NFStickyHash != "host_port")) {
		return nil, errors.New("nf_sticky_hash requires sticky mode and host or host_port")
	}
	s.balance = &urlBalance{sticky: o.NFSelection == "sticky", withPort: o.NFStickyHash == "host_port", tolerance: o.NFPoolTolerance}
	return &balancedURLTest{s}, nil
}

func (g *URLTestGroup) members() []adapter.Outbound {
	g.membersMu.RLock()
	defer g.membersMu.RUnlock()
	return g.outbounds // providers publish a fresh slice, never mutate it
}

func (s *balancedURLTest) SelectForConnection(ctx context.Context, network string) (adapter.Outbound, error) {
	var dst M.Socksaddr
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		dst = metadata.Destination
	}
	return s.SelectForDestination(ctx, network, dst)
}

func (s *balancedURLTest) SelectForDestination(ctx context.Context, network string, dst M.Socksaddr) (adapter.Outbound, error) {
	return s.pick(ctx, N.NetworkName(network), dst)
}

func (s *URLTest) pick(ctx context.Context, network string, dst M.Socksaddr) (adapter.Outbound, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	g := s.group
	if g == nil || g.closed.Load() || !g.started.Load() {
		return nil, ErrNoEligibleMember
	}
	g.Touch()
	b := s.balance
	counter := &b.tcp
	if network == N.NetworkUDP {
		counter = &b.udp
	} else if network != N.NetworkTCP {
		return nil, N.ErrUnknownNetwork
	}
	type sample struct {
		out   adapter.Outbound
		delay uint16
	}
	members := g.members()
	live := make([]sample, 0, len(members))
	best := uint16(65535)
	for _, out := range members {
		if !slices.Contains(out.Network(), network) {
			continue
		}
		h := g.history.LoadURLTestHistory(RealTag(out, network))
		if h == nil {
			continue
		}
		best = min(best, h.Delay)
		live = append(live, sample{out, h.Delay})
	}
	pool := live[:0]
	for _, item := range live {
		if b.tolerance == nil || item.delay-best <= *b.tolerance {
			pool = append(pool, item)
		}
	}
	if len(pool) == 0 {
		return nil, ErrNoEligibleMember
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !b.sticky {
		return pool[(counter.Add(1)-1)%uint64(len(pool))].out, nil
	}
	key := strings.ToLower(dst.AddrString())
	if key == "" {
		return nil, errors.New("sticky URLTest requires a destination")
	}
	if b.withPort {
		key = strings.ToLower(dst.String())
	}
	// Rendezvous selection is independent of provider order and keeps no
	// unbounded per-destination state. This hash is only for load distribution.
	var highest uint64
	var chosen adapter.Outbound
	for _, item := range pool {
		h := fnv.New64a()
		h.Write([]byte(item.out.Tag()))
		h.Write([]byte{0})
		h.Write([]byte(key))
		if score := h.Sum64(); chosen == nil || score > highest {
			chosen, highest = item.out, score
		}
	}
	return chosen, nil
}
