package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func OpenTunnel(ctx context.Context, log logger.ContextLogger, options TunnelOptions) (*Tunnel, error) {
	t, err := NewTunnel(ctx, log, options)
	if err != nil {
		return nil, err
	}
	if err = t.Start(true); err != nil {
		_ = t.Close()
		return nil, err
	}
	return t, nil
}

// ManagedClient is limited to direct, fixed-transport user-space CONNECT-IP.
// A generation owns its stack and both pumps. No dial can cross its teardown.
type ManagedClient struct {
	hd3                         bool
	requested                   string
	released                    atomic.Bool
	ctx                         context.Context
	cancel                      context.CancelFunc
	open                        func() (*Tunnel, error)
	suspendAfter, teardownAfter time.Duration
	owners                      int

	mu        sync.Mutex
	tunnel    *Tunnel
	suspended bool
	timer     *time.Timer
	epoch     uint64
	opening   int
	live      map[*socketLease]bool // true for TCP
	dials     sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

func NewManagedClient(parent context.Context, log logger.ContextLogger, options TunnelOptions, suspend, teardown time.Duration, owners int) (*ManagedClient, error) {
	if options.System || options.HTTP2Fallback != nil {
		return nil, errors.New("unsupported managed MASQUE transport")
	}
	m, err := newManagedClient(parent, suspend, teardown, owners, func(ctx context.Context) (*Tunnel, error) {
		return OpenTunnel(ctx, log, options)
	})
	if err == nil {
		m.requested = requestedHTTP(options)
	}
	return m, err
}

func newManagedClient(parent context.Context, suspend, teardown time.Duration, owners int, open func(context.Context) (*Tunnel, error)) (*ManagedClient, error) {
	ctx, cancel := context.WithCancel(parent)
	m := &ManagedClient{
		ctx: ctx, cancel: cancel,
		open:         func() (*Tunnel, error) { return open(ctx) },
		suspendAfter: suspend, teardownAfter: teardown,
		owners: owners, live: make(map[*socketLease]bool),
	}
	t, err := m.open()
	if err != nil {
		cancel()
		return nil, err
	}
	m.mu.Lock()
	m.tunnel = t
	m.scheduleLocked()
	m.mu.Unlock()
	return m, nil
}

// EnableHandshakeDiagnostics only affects the temporary VPN helper.
// A socket lease ending and a tunnel actually being freed are separate events.
func (m *ManagedClient) EnableHandshakeDiagnostics() {
	m.mu.Lock()
	m.hd3 = true
	m.mu.Unlock()
}

func (m *ManagedClient) stopLocked() {
	m.epoch++
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
}

func (m *ManagedClient) scheduleLocked() {
	if m.ctx.Err() != nil || m.tunnel == nil || m.timer != nil || m.owners != 0 || m.opening != 0 || len(m.live) != 0 {
		return
	}
	delay := m.suspendAfter
	if m.suspended {
		delay = m.teardownAfter
	}
	if delay <= 0 {
		return
	}
	m.epoch++
	token := m.epoch
	m.timer = time.AfterFunc(delay, func() { m.expire(token) })
}

func (m *ManagedClient) expire(token uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if token != m.epoch || m.timer == nil || m.ctx.Err() != nil {
		return
	}
	m.stopLocked()
	t := m.tunnel
	// Closed application sockets may leave FINs and retransmissions behind.
	stack, ok := t.device.(interface{ idleSafe() bool })
	if !ok || !stack.idleSafe() {
		m.scheduleLocked()
		return
	}
	if m.suspended {
		start := time.Now()
		if err := t.Close(); err != nil {
			t.logger.ErrorContext(m.ctx, "MASQUE idle teardown: ", err)
		}
		if m.hd3 {
			t.logger.Info("HD3 stage=MASQUE_TEARDOWN stage_ms=", time.Since(start).Milliseconds())
		}
		m.tunnel = nil
		m.suspended = false
		return
	}
	if err := t.suspend(); err != nil {
		t.logger.ErrorContext(m.ctx, "MASQUE idle suspend: ", err)
	}
	m.suspended = true
	m.scheduleLocked()
}

func (m *ManagedClient) ResetNetwork() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx.Err() == nil && m.tunnel != nil {
		m.tunnel.ResetNetwork()
	}
}

func (m *ManagedClient) Close() error {
	m.closeOnce.Do(func() {
		started := time.Now()
		defer m.released.Store(true)
		m.cancel()
		m.mu.Lock()
		m.stopLocked()
		t := m.tunnel
		trace := m.hd3
		m.tunnel = nil
		sockets := make([]*socketLease, 0, len(m.live))
		for l := range m.live {
			sockets = append(sockets, l)
		}
		m.mu.Unlock()
		for _, l := range sockets {
			m.closeErr = errors.Join(m.closeErr, l.Close())
		}
		m.dials.Wait()
		if t != nil {
			m.closeErr = errors.Join(m.closeErr, t.Close())
			// Client cancellation bypasses the idle teardown timer. Report
			// completion only after joining dials and closing the tunnel.
			if trace && t.logger != nil {
				u := m.Usage()
				t.logger.Info("HD43 masque=CLIENT ok=", m.closeErr == nil, " pending=", u.TCP+u.UDP+u.Opening, " ms=", time.Since(started).Milliseconds())
			}
		}
	})
	return m.closeErr
}

// Keep the generation pinned during DNS without waking an idle tunnel for
// a failed lookup. The DNS router owns its own cancellation and shutdown.
func (m *ManagedClient) BeginLookup(ctx context.Context) (context.Context, func(), error) {
	_, ctx, finish, err := m.begin(ctx, false)
	return ctx, finish, err
}

func (m *ManagedClient) begin(ctx context.Context, dial bool) (*Tunnel, context.Context, func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if m.ctx.Err() != nil {
		return nil, nil, nil, net.ErrClosed
	}
	if dial {
		if m.tunnel == nil {
			t, err := m.open()
			if err != nil {
				return nil, nil, nil, err
			}
			m.tunnel = t
		}
		if m.suspended {
			m.tunnel.resume()
			m.suspended = false
		}
		m.dials.Add(1)
	}
	m.stopLocked()
	m.opening++
	child, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(m.ctx, cancel)
	return m.tunnel, child, sync.OnceFunc(func() {
		stop()
		cancel()
		m.mu.Lock()
		m.opening--
		m.scheduleLocked()
		m.mu.Unlock()
		if dial {
			m.dials.Done()
		}
	}), nil
}

type socketLease struct {
	owner  *ManagedClient
	socket io.Closer
	once   sync.Once
	err    error
}

func (l *socketLease) Close() error {
	l.once.Do(func() {
		l.err = l.socket.Close()
		m := l.owner
		m.mu.Lock()
		delete(m.live, l)
		m.scheduleLocked()
		m.mu.Unlock()
	})
	return l.err
}

func (m *ManagedClient) publish(ctx context.Context, s io.Closer, tcp bool) (*socketLease, error) {
	m.mu.Lock()
	err := ctx.Err()
	if m.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err != nil {
		m.mu.Unlock()
		_ = s.Close()
		return nil, err
	}
	l := &socketLease{owner: m, socket: s}
	m.live[l] = tcp
	m.mu.Unlock()
	return l, nil
}

// Preserve TCP half-close and the connected UDP PacketConn methods. Only
// full Close releases the lease, even after a long interval without packets.
type halfConn interface {
	net.Conn
	CloseWrite() error
	CloseRead() error
}
type managedTCP struct {
	halfConn
	lease *socketLease
}

func (c *managedTCP) Close() error { return c.lease.Close() }

type udpConn interface {
	net.Conn
	net.PacketConn
}
type managedUDP struct {
	udpConn
	lease *socketLease
}

func (c *managedUDP) Close() error { return c.lease.Close() }

type managedPacket struct {
	net.PacketConn
	lease *socketLease
}

func (c *managedPacket) Close() error { return c.lease.Close() }

func (m *ManagedClient) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	t, ctx, finish, err := m.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer finish()
	c, err := t.DialContext(ctx, network, dst)
	if err != nil {
		return nil, err
	}
	tcp := N.NetworkName(network) == N.NetworkTCP
	lease, err := m.publish(ctx, c, tcp)
	if err != nil {
		return nil, err
	}
	if tcp {
		if c, ok := c.(halfConn); ok {
			return &managedTCP{c, lease}, nil
		}
	} else if c, ok := c.(udpConn); ok {
		return &managedUDP{c, lease}, nil
	}
	_ = lease.Close()
	return nil, errors.New("unexpected managed MASQUE socket type")
}

func (m *ManagedClient) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	t, ctx, finish, err := m.begin(ctx, true)
	if err != nil {
		return nil, err
	}
	defer finish()
	c, err := t.ListenPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	lease, err := m.publish(ctx, c, false)
	if err != nil {
		return nil, err
	}
	return &managedPacket{c, lease}, nil
}

// ManagedUsage describes local ownership only. It does not probe the peer.
type ManagedUsage struct {
	TCP, UDP, Opening, ChainOwners int
	Built, Suspended               bool
}

func (m *ManagedClient) Usage() (u ManagedUsage) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u.Opening, u.ChainOwners = m.opening, m.owners
	u.Built, u.Suspended = m.tunnel != nil, m.suspended && m.tunnel != nil
	for _, tcp := range m.live {
		if tcp {
			u.TCP++
		} else {
			u.UDP++
		}
	}
	return
}
