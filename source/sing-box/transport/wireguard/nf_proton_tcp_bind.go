package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/chainstats"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

const (
	protonTCPDialTimeout = 5 * time.Second
	protonTCPFrameTimeout = 10 * time.Second
	protonTCPRetryDelay = 250 * time.Millisecond
)

var _ conn.Bind = (*protonTCPBind)(nil)

// One fixed, resolved peer per bind. The existing sing-box dialer owns
// protection, routing, interface selection and any configured detour.
type protonTCPBind struct {
	ctx context.Context
	dialer N.Dialer
	endpoint netip.AddrPort
	counter *chainstats.Counter
	mu sync.Mutex
	session *protonTCPSession
}

type protonTCPSession struct {
	ctx context.Context
	cancel context.CancelFunc
	dialMu sync.Mutex
	mu sync.Mutex
	stream *protonTCPStream
	retryAt time.Time
}

type protonTCPStream struct {
	net.Conn
	codec protonTCPCodec
	txMu sync.Mutex
	rxMu sync.Mutex
	closeOnce sync.Once
}

func newProtonTCPBind(ctx context.Context, dialer N.Dialer, endpoint netip.AddrPort, counter *chainstats.Counter) (*protonTCPBind, error) {
	if ctx == nil || dialer == nil || !endpoint.IsValid() || endpoint.Port() == 0 || endpoint.Addr().IsUnspecified() {
		return nil, errors.New("proton tcp: a dialer and resolved peer are required")
	}
	return &protonTCPBind{ctx: ctx, dialer: dialer, endpoint: endpoint, counter: counter}, nil
}

func (b *protonTCPBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.session != nil { return nil, 0, conn.ErrBindAlreadyOpen }
	if port != 0 { return nil, 0, errors.New("proton tcp: explicit WireGuard listen port unsupported") }
	if err := b.ctx.Err(); err != nil { return nil, 0, err }
	ctx, cancel := context.WithCancel(b.ctx)
	s := &protonTCPSession{ctx: ctx, cancel: cancel}
	context.AfterFunc(ctx, s.closeStream)
	b.session = s
	return []conn.ReceiveFunc{func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		return b.receive(s, p, sizes, eps)
	}}, 0, nil
}

func (b *protonTCPBind) Close() error {
	b.mu.Lock()
	s := b.session
	b.session = nil
	b.mu.Unlock()
	if s != nil {
		s.cancel()
		s.closeStream()
	}
	return nil
}

func (s *protonTCPSession) closeStream() {
	s.mu.Lock()
	stream := s.stream
	s.stream = nil
	s.mu.Unlock()
	if stream != nil { stream.close() }
}

func (s *protonTCPSession) invalidate(stream *protonTCPStream) {
	s.mu.Lock()
	if s.stream == stream {
		s.stream = nil
		s.retryAt = time.Now().Add(protonTCPRetryDelay)
	}
	s.mu.Unlock()
	stream.close()
}

func (s *protonTCPStream) close() {
	s.closeOnce.Do(func() { _ = s.Conn.Close() })
}

func (s *protonTCPSession) current(stream *protonTCPStream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ctx.Err() == nil && s.stream == stream
}

func (b *protonTCPBind) connect(s *protonTCPSession) (*protonTCPStream, error) {
	s.dialMu.Lock()
	defer s.dialMu.Unlock()
	s.mu.Lock()
	if s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil, net.ErrClosed
	}
	if s.stream != nil {
		stream := s.stream
		s.mu.Unlock()
		return stream, nil
	}
	retryAt := s.retryAt
	s.mu.Unlock()
	if delay := time.Until(retryAt); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-s.ctx.Done(): return nil, net.ErrClosed
		case <-timer.C:
		}
	}
	ctx, cancel := context.WithTimeout(s.ctx, protonTCPDialTimeout)
	defer cancel()
	raw, err := b.dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(b.endpoint))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || ctx.Err() != nil || err != nil || raw == nil {
		if raw != nil { _ = raw.Close() }
		s.retryAt = time.Now().Add(protonTCPRetryDelay)
		if s.ctx.Err() != nil { return nil, net.ErrClosed }
		if err != nil { return nil, err }
		if ctx.Err() != nil { return nil, ctx.Err() }
		return nil, errors.New("proton tcp: dialer returned no connection")
	}
	stream := &protonTCPStream{Conn: raw}
	s.stream = stream
	return stream, nil
}

func (b *protonTCPBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil { return nil, err }
	if ap != b.endpoint { return nil, conn.ErrWrongEndpointType }
	return remoteEndpoint(ap), nil
}

func (*protonTCPBind) BatchSize() int { return 1 }

func (*protonTCPBind) SetMark(mark uint32) error {
	if mark != 0 { return errors.New("proton tcp: use dialer routing_mark instead of WireGuard fwmark") }
	return nil
}

func (b *protonTCPBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	endpoint, ok := ep.(remoteEndpoint)
	if !ok || netip.AddrPort(endpoint) != b.endpoint { return conn.ErrWrongEndpointType }
	for _, p := range bufs {
		if offset < 0 || offset > len(p) { return errProtonTCPFrame }
	}
	b.mu.Lock()
	s := b.session
	b.mu.Unlock()
	if s == nil { return net.ErrClosed }
	stream, err := b.connect(s)
	if err != nil { return err }
	stream.txMu.Lock()
	defer stream.txMu.Unlock()
	if !s.current(stream) { return net.ErrClosed }
	for _, p := range bufs {
		if err = stream.SetWriteDeadline(time.Now().Add(protonTCPFrameTimeout)); err == nil {
			err = stream.codec.WritePacket(stream.Conn, p[offset:])
		}
		if err == nil { err = stream.SetWriteDeadline(time.Time{}) }
		if err != nil {
			// Never replay a possibly partially delivered record.
			s.invalidate(stream)
			return err
		}
		if b.counter != nil { b.counter.AddTX(int64(len(p)-offset)) }
	}
	return nil
}

// Idle streams may wait indefinitely. Once a record starts, its remaining
// bytes must arrive within a bounded deadline (including a split header).
type protonTCPFrameReader struct {
	net.Conn
	started bool
}

func (r *protonTCPFrameReader) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if n > 0 && !r.started {
		r.started = true
		if deadlineErr := r.Conn.SetReadDeadline(time.Now().Add(protonTCPFrameTimeout)); deadlineErr != nil {
			return n, deadlineErr
		}
	}
	return n, err
}

func (b *protonTCPBind) receive(s *protonTCPSession, packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	if len(packets) == 0 || len(sizes) == 0 || len(eps) == 0 { return 0, io.ErrShortBuffer }
	stream, err := b.connect(s)
	if err != nil { return protonTCPReceiveRetry(s) }
	stream.rxMu.Lock()
	defer stream.rxMu.Unlock()
	if !s.current(stream) { return protonTCPReceiveRetry(s) }
	n, err := stream.codec.ReadPacket(&protonTCPFrameReader{Conn: stream.Conn}, packets[0])
	if err == nil { err = stream.SetReadDeadline(time.Time{}) }
	if err != nil {
		s.invalidate(stream)
		return protonTCPReceiveRetry(s)
	}
	if !s.current(stream) { return protonTCPReceiveRetry(s) }
	sizes[0], eps[0] = n, remoteEndpoint(b.endpoint)
	if b.counter != nil { b.counter.AddRX(int64(n)) }
	return 1, nil
}

// The WireGuard receive loop treats permanent net.Error as terminal. Keep
// this bind's receiver alive across recoverable stream failures instead.
func protonTCPReceiveRetry(s *protonTCPSession) (int, error) {
	timer := time.NewTimer(protonTCPRetryDelay)
	defer timer.Stop()
	select {
	case <-s.ctx.Done(): return 0, net.ErrClosed
	case <-timer.C: return 0, nil
	}
}
