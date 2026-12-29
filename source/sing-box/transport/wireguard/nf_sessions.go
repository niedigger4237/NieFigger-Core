package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/wgbudget"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// All mutable fields except WaitGroup and Once are protected by stateAccess.
// A live socket, including silent UDP, owns its generation until Close returns.
type clientLifecycle struct {
	idleState
	slot         *wgbudget.Slot
	stackOptions DeviceOptions
	ctx          context.Context
	cancel       context.CancelFunc
	pending      sync.WaitGroup
	opening      int
	live         map[*clientSession]bool // true for TCP
	chainOwners  int
	forwarding   bool
	close        sync.Once
	closeErr     error
}

func validateClient(o EndpointOptions) error {
	if o.NFIdleTeardown != 0 && (o.NFIdleSuspend == 0 || o.NFIdleTeardown < time.Second) {
		return errors.New("nf_idle_teardown requires nf_idle_suspend and a duration of at least 1s")
	}
	if o.NFIdleSuspend != 0 && (!o.NFManagedClient || o.NFIdleSuspend < time.Second) {
		return errors.New("nf_idle_suspend requires nf_managed_client and a duration of at least 1s")
	}
	if !o.NFManagedClient {
		return nil
	}
	if o.Context == nil || !o.NFLazyBuild || o.DisablePauses || o.NFChainPeerCounter != "" || o.ChainCounter != nil ||
		len(o.Peers) != 1 || len(o.Peers[0].Reserved) != 0 || o.Peers[0].Endpoint.Addr.IsUnspecified() {
		return errors.New("nf_managed_client requires nf_lazy_build, ordinary UDP, pauses enabled and no reserved bytes or chain counters")
	}
	if wgbudget.FromContext(o.Context) != nil && o.NFIdleTeardown == 0 {
		return errors.New("nf_managed_wireguard_limit requires nf_idle_teardown on managed clients")
	}
	return nil // validateLazyBuild also checks transport, detour, keepalive and system mode.
}

func newClientLifecycle(o EndpointOptions) *clientLifecycle {
	if !o.NFManagedClient {
		return nil
	}
	ctx, cancel := context.WithCancel(o.Context)
	return &clientLifecycle{ctx: ctx, cancel: cancel, live: make(map[*clientSession]bool)}
}

func (e *Endpoint) ManagedClient() bool { return e.managed != nil }

func (e *Endpoint) PinChain(owners int) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if m := e.managed; m != nil {
		m.chainOwners = max(m.chainOwners, owners)
		e.scheduleIdleLocked()
	}
}

// L3 injection does not carry a per-flow Close. Keep the generation until
// endpoint close even if the return path is temporarily detached.
func (e *Endpoint) pinPackets() (func(), error) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.closed {
		return nil, net.ErrClosed
	}
	if !e.lazyAllowed.Load() {
		return nil, errors.New("WireGuard client not started")
	}
	if err := e.ensureTransportLocked(e.managed.ctx); err != nil {
		return nil, err
	}
	e.managed.forwarding = true
	e.managed.stopTimer()
	e.managed.pending.Add(1)
	return e.managed.pending.Done, nil
}

// BeginDial also covers DNS resolution and gaps between serial attempts.
// Raw transport callers acquire their own reservation below.
func (e *Endpoint) BeginDial(ctx context.Context) (context.Context, func(), error) {
	m := e.managed
	if m == nil {
		return ctx, func() {}, e.EnsureTransport(ctx)
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.closed {
		return nil, nil, net.ErrClosed
	}
	if !e.lazyAllowed.Load() {
		return nil, nil, errors.New("WireGuard client not started")
	}
	if err := e.ensureTransportLocked(ctx); err != nil {
		return nil, nil, err
	}
	m.stopTimer()
	m.opening++
	m.pending.Add(1)
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	return ctx, sync.OnceFunc(func() {
		stop()
		cancel()
		e.stateAccess.Lock()
		m.opening--
		e.scheduleIdleLocked()
		e.stateAccess.Unlock()
		m.pending.Done()
	}), nil
}

type clientSession struct {
	shutdown func() error
	release  func()
}

func (s *clientSession) Close() error {
	err := s.shutdown()
	s.release()
	return err
}

func (e *Endpoint) publish(ctx context.Context, conn io.Closer, tcp bool) (*clientSession, error) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	m := e.managed
	err := ctx.Err()
	if e.closed {
		err = net.ErrClosed
	} else if err == nil {
		err = m.ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	s := &clientSession{shutdown: sync.OnceValue(conn.Close)}
	s.release = sync.OnceFunc(func() {
		e.stateAccess.Lock()
		delete(m.live, s)
		e.scheduleIdleLocked()
		e.stateAccess.Unlock()
	})
	m.live[s] = tcp
	return s, nil
}

// Preserve gVisor half-close semantics. A FIN does not release ownership.
type halfConn interface {
	net.Conn
	CloseRead() error
	CloseWrite() error
}

type clientTCP struct {
	halfConn
	session *clientSession
}

func (c *clientTCP) Close() error { return c.session.Close() }

type datagramConn interface {
	net.Conn
	net.PacketConn
}

type clientUDP struct {
	datagramConn
	session *clientSession
}

func (c *clientUDP) Close() error { return c.session.Close() }

type clientPacket struct {
	net.PacketConn
	session *clientSession
}

func (c *clientPacket) Close() error { return c.session.Close() }

func (e *Endpoint) dialManaged(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	ctx, finish, err := e.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	c, err := e.tunDevice.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	tcp := N.NetworkName(network) == N.NetworkTCP
	s, err := e.publish(ctx, c, tcp)
	if err != nil {
		return nil, err
	}
	if tcp {
		if c, ok := c.(halfConn); ok {
			return &clientTCP{c, s}, nil
		}
	} else if c, ok := c.(datagramConn); ok {
		return &clientUDP{c, s}, nil
	}
	_ = s.Close()
	return nil, errors.New("unexpected WireGuard stack socket capabilities")
}

func (e *Endpoint) listenManaged(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	ctx, finish, err := e.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	c, err := e.tunDevice.ListenPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	s, err := e.publish(ctx, c, false)
	if err != nil {
		return nil, err
	}
	return &clientPacket{c, s}, nil
}

// ClientUsage is a point-in-time ownership snapshot. Opening includes
// reservations for both DNS resolution and individual stack dials.
type ClientUsage struct {
	TCP, UDP, Opening, ChainOwners int
	Forwarding                     bool
}

func (e *Endpoint) ClientUsage() (usage ClientUsage) {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if m := e.managed; m != nil && !e.closed {
		usage.Opening, usage.ChainOwners, usage.Forwarding = m.opening, m.chainOwners, m.forwarding
		for _, tcp := range m.live {
			if tcp {
				usage.TCP++
			} else {
				usage.UDP++
			}
		}
	}
	return
}
