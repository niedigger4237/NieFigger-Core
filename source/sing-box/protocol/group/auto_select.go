package group

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group/autoselect"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

func RegisterAutoSelect(registry *outbound.Registry) {
	outbound.Register[option.AutoSelectOutboundOptions](registry, C.TypeAutoSelect, NewAutoSelect)
}

var (
	_ adapter.PerConnectionGroup      = (*AutoSelect)(nil)
	_ adapter.Lifecycle               = (*AutoSelect)(nil)
	_ adapter.InterfaceUpdateListener = (*AutoSelect)(nil)
)

var ErrNoEligibleMember = errors.New("auto_select: no eligible member")

type AutoSelect struct {
	outbound.Adapter
	manager adapter.OutboundManager
	plan    *autoSelectPlan

	mu       sync.RWMutex
	bound    *autoSelectMembers
	ctx      context.Context
	paused   pause.Manager
	observer *autoselect.Observer
	closed   bool

	rotation             sync.Mutex
	nextTCP, nextUDP     int
	smoothTCP, smoothUDP smoothRotation
}

func NewAutoSelect(ctx context.Context, _ adapter.Router, _ log.ContextLogger, tag string, opts option.AutoSelectOutboundOptions) (adapter.Outbound, error) {
	p, err := newAutoSelectPlan(tag, opts)
	if err != nil {
		return nil, err
	}
	return &AutoSelect{
		Adapter: outbound.NewAdapter(C.TypeAutoSelect, tag, nil, p.dependencies),
		manager: service.FromContext[adapter.OutboundManager](ctx), plan: p,
	}, nil
}

func (s *AutoSelect) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	switch stage {
	case adapter.StartStateStart:
		if s.bound != nil {
			return errors.New("auto_select already bound")
		}
		b, err := s.plan.bind(s.manager, s.Tag())
		if err != nil {
			return err
		}
		s.bound = b
		scope.Add(s.Close)
	case adapter.StartStateStarted:
		if s.bound == nil || s.ctx != nil {
			return errors.New("invalid auto_select start order")
		}
		ctx := scope.Context()
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.bound.observer.Mode != 0 {
			o, err := autoselect.StartObserver(ctx, s.bound.observer, s.bound.members)
			if err != nil {
				return err
			}
			s.observer = o
		}
		s.paused = service.FromContext[pause.Manager](ctx)
		s.ctx = ctx
	}
	return nil
}

func (s *AutoSelect) Close() error {
	s.mu.Lock()
	s.closed = true
	o := s.observer
	s.mu.Unlock()
	if o != nil {
		return o.Close()
	}
	return nil
}

func (s *AutoSelect) InterfaceUpdated(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() == nil && !s.closed {
		s.smoothTCP, s.smoothUDP = smoothRotation{}, smoothRotation{}
	}
	if ctx.Err() == nil && !s.closed && s.observer != nil {
		s.observer.Refresh()
	}
}

func (s *AutoSelect) Network() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var networks []string
	if s.bound != nil {
		if len(s.bound.tcp) > 0 {
			networks = append(networks, N.NetworkTCP)
		}
		if len(s.bound.udp) > 0 {
			networks = append(networks, N.NetworkUDP)
		}
	}
	return networks
}

// PinsOutbound includes indirect detours and the optional control proxy.
// Changing any of them requires rebuilding the group and its history.
func (s *AutoSelect) PinsOutbound(tag string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.bound != nil && s.bound.dependencies[tag] != nil
}

func (s *AutoSelect) All() []string {
	return slices.Clone(s.plan.dependencies[:len(s.plan.members)])
}

// This group never pins an active member or interrupts established streams.
// A routing decision belongs to the connection's OutboundChain.
func (*AutoSelect) Selected(string) adapter.Outbound  { return nil }
func (*AutoSelect) AttachConnection(io.Closer) func() { return func() {} }

func (s *AutoSelect) ready() bool {
	return s.ctx != nil && !s.closed && s.ctx.Err() == nil && (s.paused == nil || !s.paused.IsPaused())
}

// pool is also used by read-only API snapshots. Always return provider tags.
func (s *AutoSelect) pool(network string, reports []autoselect.Observation) ([]string, error) {
	var tags []string
	switch network {
	case N.NetworkTCP:
		tags = s.bound.tcp
	case N.NetworkUDP:
		tags = s.bound.udp
	default:
		return nil, N.ErrUnknownNetwork
	}
	switch s.plan.strategy {
	case leastPing:
		if tag := autoselect.LeastPing(tags, reports); tag != "" {
			return []string{tag}, nil
		}
		return nil, nil
	case leastLoad:
		return autoselect.LeastLoadPool(tags, reports, s.plan.policy, s.plan.costs)
	default:
		// Xray random and roundRobin include unobserved members, but
		// exclude known failures when an observer is configured.
		if len(reports) == 0 {
			return tags, nil
		}
		failed := make(map[string]bool)
		for _, r := range reports {
			if r.All == r.Failed {
				failed[r.Tag] = true
			}
		}
		pool := make([]string, 0, len(tags))
		for _, tag := range tags {
			if !failed[tag] {
				pool = append(pool, tag)
			}
		}
		return pool, nil
	}
}

func (s *AutoSelect) SelectForConnection(ctx context.Context, network string) (adapter.Outbound, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.ready() {
		return nil, fmt.Errorf("%w: group %q inactive", ErrNoEligibleMember, s.Tag())
	}
	network = N.NetworkName(network)
	if network == N.NetworkUDP && len(s.bound.udp) == 0 {
		return nil, &adapter.UnsupportedOutboundNetworkError{Network: network, Tag: s.Tag(), Cause: ErrNoEligibleMember}
	}
	var rotation *smoothRotation
	if s.plan.weights != nil {
		s.rotation.Lock()
		defer s.rotation.Unlock()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rotation = &s.smoothTCP
		if network == N.NetworkUDP {
			rotation = &s.smoothUDP
		}
	}
	var reports []autoselect.Observation
	if s.observer != nil {
		reports = s.observer.Snapshot()
	}
	pool, err := s.pool(network, reports)
	if err != nil {
		return nil, err
	}
	if len(pool) == 0 {
		if rotation != nil {
			*rotation = smoothRotation{}
		}
		if s.observer != nil {
			s.observer.RetryUnavailable()
		}
		return nil, fmt.Errorf("%w for %s in %q", ErrNoEligibleMember, network, s.Tag())
	}
	var index int
	switch s.plan.strategy {
	case weightedRoundRobin:
		index = rotation.pick(pool, s.plan.weights)
	case weightedRandom:
		index = pickWeighted(pool, s.plan.weights, rand.Int64N)
	case roundRobin:
		next := &s.nextTCP
		if network == N.NetworkUDP {
			next = &s.nextUDP
		}
		s.rotation.Lock()
		index = *next % len(pool)
		*next = (index + 1) % len(pool)
		s.rotation.Unlock()
	case leastLoad, random:
		return s.bound.byTag[autoselect.PickRandom(pool)], nil
	}
	return s.bound.byTag[pool[index]], nil
}

func (s *AutoSelect) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	out, err := s.SelectForConnection(ctx, network)
	if err != nil {
		return nil, err
	}
	return out.DialContext(ctx, network, destination)
}

func (s *AutoSelect) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	out, err := s.SelectForConnection(ctx, N.NetworkUDP)
	if err != nil {
		return nil, err
	}
	return out.ListenPacket(ctx, destination)
}

// CanCoordinateRecovery admits only a fully started, locally bound group.
// AutoSelect's existing graph pinning protects its registered dependencies.
func (s *AutoSelect) CanCoordinateRecovery() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.closed && s.bound != nil && s.ctx != nil && s.ctx.Err() == nil
}

func (s *AutoSelect) ObserveNetworkRecovery(ctx context.Context) {
	s.InterfaceUpdated(ctx)
}
