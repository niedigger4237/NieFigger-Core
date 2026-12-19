package wireguard

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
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
	adaptive bool // only S14 opt-in
	// Assigned before Open; diagnostics never include payloads or raw dialer errors.
	diagnostic func(...any)
	// Optional outer transport upgrade, immutable after construction.
	upgrade func(context.Context, net.Conn) (net.Conn, error)
    upgradeTimeout time.Duration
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
	attempt uint64 // protected by dialMu
	adaptive bool
	candidate int // protected by mu
	cached string // authenticated, session-local only; cleared on bind reopen
	failures uint // adaptive reconnect backoff
}

type protonTCPStream struct {
	net.Conn
	codec protonTCPCodec
	txMu sync.Mutex
	rxMu sync.Mutex
	closeOnce sync.Once
	id uint64
	txFrames uint64 // protected by txMu
	rxFrames uint64 // protected by rxMu
	strategy string
	pending bool // protected by session.mu
	pendingIndex uint32 // WireGuard initiation sender index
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
	s := &protonTCPSession{ctx: ctx, cancel: cancel, adaptive: b.adaptive}
	context.AfterFunc(ctx, s.closeStream)
	b.session = s
	b.logDiagnostic("bind opened peer=", b.endpoint)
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
		b.logDiagnostic("bind closed peer=", b.endpoint)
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
		if s.adaptive && stream.pending {
			s.cached = ""
			s.candidate = (s.candidate + 1) % len(protonTCPAdaptiveCandidates)
		}
		s.retryAt = time.Now().Add(s.retryDelayLocked())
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
	s.attempt++
	attempt := s.attempt
	started := time.Now()
	if protonTCPDiagnosticSample(attempt) { b.logDiagnostic("dial start peer=", b.endpoint, " attempt=", attempt) }
	raw, err := b.dialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(b.endpoint))
	dialCtxErr := ctx.Err()
	failureStage := "dial"
	if b.upgrade != nil && raw != nil && err == nil && dialCtxErr == nil && s.ctx.Err() == nil {
		if protonTCPDiagnosticSample(attempt) { b.logDiagnostic("tcp connected peer=", b.endpoint, " stream=", attempt, " elapsed=", time.Since(started).Round(time.Millisecond)); b.logDiagnostic("tls start stream=", attempt) }
		failureStage = "tls setup"
		timeout := b.upgradeTimeout
        if timeout == 0 { timeout = 5*time.Second }
        upgradeCtx, upgradeCancel := context.WithTimeout(s.ctx, timeout)
		upgraded, upgradeErr := b.upgrade(upgradeCtx, raw)
		if upgradeErr == nil { upgradeErr = upgradeCtx.Err() }
		upgradeCancel()
		if upgradeErr != nil || upgraded == nil {
			if upgradeErr == nil { upgradeErr = errors.New("proton stealth: missing TLS connection") }
			if protonTCPDiagnosticSample(attempt) { b.logDiagnostic("tls failed stream=", attempt, " reason=", protonTCPDiagnosticError(upgradeErr)) }
			if upgraded != nil { _ = upgraded.Close() }
			err = upgradeErr
		} else {
			raw = upgraded
			if protonTCPDiagnosticSample(attempt) { b.logDiagnostic("tls connected stream=", attempt) }
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || dialCtxErr != nil || err != nil || raw == nil {
		if raw != nil { _ = raw.Close() }
		s.retryAt = time.Now().Add(s.retryDelayLocked())
		if s.ctx.Err() != nil { return nil, net.ErrClosed }
		if err == nil { err = dialCtxErr }
		if err == nil { err = errors.New("proton tcp: dialer returned no connection") }
		if protonTCPDiagnosticSample(attempt) { b.logDiagnostic(failureStage, " failed peer=", b.endpoint, " attempt=", attempt, " elapsed=", time.Since(started).Round(time.Millisecond), " reason=", protonTCPDiagnosticError(err)) }
		return nil, err
	}
	stream := &protonTCPStream{Conn: raw, id: attempt}
	if s.adaptive {
		stream.strategy = protonTCPAdaptiveCandidates[s.candidate]
		if s.cached != "" { stream.strategy = s.cached }
		if stream.strategy != "baseline" {
			stream.Conn = &protonTCPByeDPIConn{Conn: raw, strategy: stream.strategy}
		}
		b.logDiagnostic("adaptive candidate=", stream.strategy, " stream=", attempt)
	}
	s.stream = stream
	if protonTCPDiagnosticSample(attempt) { b.logDiagnostic("dial connected peer=", b.endpoint, " stream=", attempt, " elapsed=", time.Since(started).Round(time.Millisecond)) }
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
	if adaptiveEndpoint, adaptiveOK := ep.(*protonTCPAuthenticatedEndpoint); adaptiveOK {
		endpoint, ok = adaptiveEndpoint.remoteEndpoint, adaptiveEndpoint.bind == b
	}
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
	// A native handshake retransmission on an unauthenticated trial opens
	// a fresh stream before sending, never replaying a partially sent frame.
	if s.adaptive && len(bufs) > 0 && protonTCPInitiation(bufs[0][offset:]) &&
		s.hasPending(stream) {
		s.invalidate(stream)
		stream.txMu.Unlock()
		stream, err = b.connect(s)
		if err != nil { return err }
		stream.txMu.Lock()
	}
	defer stream.txMu.Unlock()
	if !s.current(stream) { return net.ErrClosed }
	for _, p := range bufs {
		if s.adaptive && protonTCPInitiation(p[offset:]) {
			s.mu.Lock()
			if s.stream == stream {
				stream.pending = true
				stream.pendingIndex = binary.LittleEndian.Uint32(p[offset+4:offset+8])
			}
			s.mu.Unlock()
		}
		if err = stream.SetWriteDeadline(time.Now().Add(protonTCPFrameTimeout)); err == nil {
			err = stream.codec.WritePacket(stream.Conn, p[offset:])
		}
		if err == nil { err = stream.SetWriteDeadline(time.Time{}) }
		if err != nil {
			// Never replay a possibly partially delivered record.
			if s.ctx.Err() == nil && protonTCPDiagnosticSample(stream.id) { b.logDiagnostic("write failed stream=", stream.id, " reason=", protonTCPDiagnosticError(err)) }
			s.invalidate(stream)
			return err
		}
		stream.txFrames++
		b.logFrame("tx", stream.id, stream.txFrames, p[offset:])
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
		if s.ctx.Err() == nil && protonTCPDiagnosticSample(stream.id) { b.logDiagnostic("read failed stream=", stream.id, " reason=", protonTCPDiagnosticError(err), " reconnect=true") }
		s.invalidate(stream)
		return protonTCPReceiveRetry(s)
	}
	if !s.current(stream) { return protonTCPReceiveRetry(s) }
	stream.rxFrames++
	b.logFrame("rx", stream.id, stream.rxFrames, packets[0][:n])
	sizes[0], eps[0] = n, remoteEndpoint(b.endpoint)
	if s.adaptive { eps[0] = &protonTCPAuthenticatedEndpoint{remoteEndpoint: remoteEndpoint(b.endpoint), bind: b, session: s, stream: stream} }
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

 // Diagnostics are sampled to avoid unbounded output on rejected ports or
 // healthy high-throughput connections. Never print payloads, keys, or raw errors.
func protonTCPDiagnosticSample(n uint64) bool {
	return n <= 8 || n&(n-1) == 0
}

func (b *protonTCPBind) logDiagnostic(args ...any) {
	if b.diagnostic != nil {
		b.diagnostic(append([]any{"Proton TCP: "}, args...)...)
	}
}

func (b *protonTCPBind) logFrame(direction string, stream, number uint64, packet []byte) {
	if b.diagnostic == nil || !protonTCPDiagnosticSample(stream) || len(packet) < 4 { return }
	kind := binary.LittleEndian.Uint32(packet[:4])
	// First four frames in each direction, plus sampled handshake/control frames.
	if number > 4 && (kind < 1 || kind > 3 || !protonTCPDiagnosticSample(number)) { return }
	label := "unknown"
	switch kind {
	case 1: label = "handshake_initiation"
	case 2: label = "handshake_response"
	case 3: label = "cookie_reply"
	case 4: label = "data"
	}
	b.logDiagnostic("frame ", direction, " stream=", stream, " number=", number, " type=", label, " bytes=", len(packet))
}

func protonTCPDiagnosticError(err error) string {
	switch {
	case errors.Is(err, context.Canceled): return "canceled"
	case errors.Is(err, context.DeadlineExceeded): return "timeout"
	case errors.Is(err, net.ErrClosed): return "closed"
	case errors.Is(err, io.EOF): return "eof"
	case errors.Is(err, io.ErrUnexpectedEOF): return "truncated_frame"
	case errors.Is(err, errProtonTCPFrame): return "invalid_frame"
	case errors.Is(err, io.ErrShortBuffer): return "short_buffer"
	case errors.Is(err, io.ErrShortWrite): return "short_write"
	case errors.Is(err, syscall.ECONNREFUSED): return "connection_refused"
	case errors.Is(err, syscall.ECONNRESET): return "connection_reset"
	case errors.Is(err, syscall.EPIPE): return "broken_pipe"
	case errors.Is(err, syscall.ENETUNREACH): return "network_unreachable"
	case errors.Is(err, syscall.EHOSTUNREACH): return "host_unreachable"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM): return "permission_denied"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() { return "timeout" }
	return "other_io_error"
}

// The receive endpoint carries exact stream identity to WireGuard's
// authenticated response path. Observing a type-2 frame alone never confirms it.
type protonTCPAuthenticatedEndpoint struct {
	remoteEndpoint
	bind *protonTCPBind
	session *protonTCPSession
	stream *protonTCPStream
}

func protonTCPInitiation(p []byte) bool {
	return len(p) == 148 && binary.LittleEndian.Uint32(p[:4]) == 1
}

func (s *protonTCPSession) hasPending(stream *protonTCPStream) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream == stream && stream.pending
}

func (e *protonTCPAuthenticatedEndpoint) NFConfirmTCPHandshake(index uint32) {
	s := e.session
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil || s.stream != e.stream || !e.stream.pending || e.stream.pendingIndex != index {
		return
	}
	e.stream.pending = false
	s.cached = e.stream.strategy
	s.failures = 0
	e.bind.logDiagnostic("adaptive authenticated strategy=", s.cached, " stream=", e.stream.id)
}

func (s *protonTCPSession) retryDelayLocked() time.Duration {
	if !s.adaptive { return protonTCPRetryDelay }
	if s.failures < 5 { s.failures++ }
	return protonTCPRetryDelay * (1 << (s.failures-1))
}
