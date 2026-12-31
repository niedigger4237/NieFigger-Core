package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type tunnelSession struct {
	conn           IpConn
	closer         io.Closer
	once           sync.Once
	err            error
	sent, received bool // each accessed only by its own packet pump
}

func (s *tunnelSession) close() error {
	s.once.Do(func() {
		// Close the outer transport first to interrupt blocked packet I/O.
		var outer error
		if s.closer != nil {
			outer = s.closer.Close()
		}
		s.err = errors.Join(outer, s.conn.Close())
	})
	return s.err
}

type tunnelConnectFunc func(context.Context) (io.Closer, IpConn, *http.Response, error)

type Tunnel struct {
	ctx     context.Context
	cancel  context.CancelFunc
	logger  logger.ContextLogger
	options TunnelOptions
	device  Device
	connect tunnelConnectFunc

	lifecycle sync.Mutex
	started   bool
	closed    bool
	closeOnce sync.Once
	closeErr  error
	workers   sync.WaitGroup

	connectMu     sync.Mutex
	retireMu      sync.Mutex    // serialize detach through outer close, never held over CONNECT
	paused        chan struct{} // stateMu, closed on resume
	stateMu       sync.Mutex
	diagnostics   sessionDiagnostics
	hd5Wait       chan struct{}
	hd5Err        error
	session       *tunnelSession
	nextAttempt   time.Time
	setupFailures uint8           // protected by stateMu
	networkCtx    context.Context // protected by stateMu
	networkCancel context.CancelFunc
}

func NewTunnel(ctx context.Context, logger logger.ContextLogger, options TunnelOptions) (*Tunnel, error) {
	ctx, cancel := context.WithCancel(ctx)
	device, err := NewDevice(DeviceOptions{
		Context: ctx, Logger: logger, System: options.System, UDPTimeout: options.UDPTimeout,
		CreateDialer: options.CreateDialer, Name: options.Name, MTU: connectIPMTU,
		Address: options.Address, AllowedAddress: options.AllowedAddress,
	})
	if err != nil {
		cancel()
		return nil, E.Cause(err, "create MASQUE device")
	}
	t := &Tunnel{ctx: ctx, cancel: cancel, logger: logger, options: options, device: device}
	dial := func(endpoint net.Addr, useHTTP2 bool) tunnelConnectFunc {
		return func(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
			transport := "H3"
			if useHTTP2 {
				transport = "H2"
			}
			measure := t.beginAttempt(useHTTP2)
			start := time.Now()
			logger.InfoContext(ctx, "MASQUE ", transport, " attempt")
			quicConfig := tunnelQUICConfig(options.UDPKeepalivePeriod, options.UDPInitialPacketSize)
			if !useHTTP2 {
				logger.DebugContext(ctx, "MASQUE H3 QUIC config: inner_mtu=", connectIPMTU, " initial_packet_size=", quicConfig.InitialPacketSize, " pmtud=", !quicConfig.DisablePathMTUDiscovery, " dial=DialEarly cid=library-default resumption=false")
			}
			closer, conn, rsp, err := connectTunnel(ctx, options.Dialer, options.TLSConfig,
				quicConfig,
				"https://cloudflareaccess.com", endpoint, useHTTP2, options.CongestionControl, func(net.Addr) {
					logger.DebugContext(ctx, "MASQUE H3 UDP socket ready; starting QUIC handshake")
				}, h3ExchangeOptions{measure: &measure, timeout: options.HandshakeTimeout, stage: func(stage string) {
					logger.DebugContext(ctx, "MASQUE H3 ", stage, " after ", time.Since(start).Round(time.Millisecond))
				}, diagnostic: func(summary string) {
					logger.DebugContext(ctx, "MASQUE H3 diagnostic: ", summary)
				}})
			t.endAttempt(&measure, rsp, err)
			if rsp != nil {
				logger.InfoContext(ctx, "MASQUE ", transport, " CONNECT status=", rsp.StatusCode)
			}
			if err != nil {
				logger.DebugContext(ctx, "MASQUE ", transport, " setup failed after ", time.Since(start).Round(time.Millisecond), " stage=", measure.phase, " error=", diagnosticError(err, rsp, measure.phase))
			} else {
				logger.InfoContext(ctx, "MASQUE ", transport, " setup completed after ", time.Since(start).Round(time.Millisecond))
			}
			return closer, conn, rsp, err
		}
	}
	t.connect = dial(options.Endpoint, options.UseHTTP2)
	if options.Handshake != nil {
		if options.HTTP2Fallback != nil || options.UseHTTP2 || options.System {
			cancel()
			_ = device.Close()
			return nil, errors.New("HD5 requires fixed userspace H3")
		}
		t.connect = t.hd5Connect
		t.hd5Wait = make(chan struct{})
	}
	if options.HTTP2Fallback != nil {
		if options.UseHTTP2 {
			cancel()
			_ = device.Close()
			return nil, errors.New("MASQUE automatic HTTP/2 fallback requires HTTP/3 primary")
		}
		auto := &autoHTTP2Connector{
			onFallback: t.fallback,
			h3:         t.connect,
			h2:         dial(options.HTTP2Fallback, true),
			timeout:    t.handshakeTimeout(),
			h3Timeout:  autoH3Timeout(options.HandshakeTimeout),
			logger:     logger,
		}
		t.connect = auto.connect
	}
	return t, nil
}

func (e *Tunnel) Start(resolve bool) error {
	e.lifecycle.Lock()
	defer e.lifecycle.Unlock()
	if e.closed || e.ctx.Err() != nil {
		return net.ErrClosed
	}
	if !resolve || e.started {
		return nil
	}
	if err := e.device.Start(); err != nil {
		return err
	}
	e.started = true
	e.workers.Add(2)
	go e.sendPackets()
	go e.receivePackets()
	return nil
}

func (e *Tunnel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if e.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := e.waitHD5(ctx); err != nil {
		return nil, err
	}
	return e.device.DialContext(ctx, network, destination)
}

func (e *Tunnel) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if e.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if err := e.waitHD5(ctx); err != nil {
		return nil, err
	}
	return e.device.ListenPacket(ctx, destination)
}

func (e *Tunnel) Close() error {
	e.closeOnce.Do(func() {
		// Cancellation must precede waiting on the connection or lifecycle locks.
		e.cancel()
		e.lifecycle.Lock()
		e.closed = true
		e.lifecycle.Unlock()
		sessionErr := e.retire(false)
		deviceErr := e.device.Close()
		e.workers.Wait()
		e.closeErr = errors.Join(sessionErr, deviceErr)
		e.stateMu.Lock()
		e.diagnostics.value.CloseCompleted = true
		e.diagnostics.value.CloseFailed = e.closeErr != nil
		e.stateMu.Unlock()
	})
	return e.closeErr
}

// ResetNetwork retires only the outer CONNECT session, preserving the inner
// virtual device. Cancel pending setup and backoff from the old underlay.
func (e *Tunnel) ResetNetwork() {
	if e.ctx.Err() != nil {
		return
	}
	if e.options.Handshake != nil {
		e.hd5Signal("NETWORK_CHANGED", "RESET")
	}
	_ = e.retire(false)
	e.logger.DebugContext(e.ctx, "MASQUE outer session reset for network change")
}

func (e *Tunnel) retryDelay() time.Duration {
	if e.options.ReconnectDelay <= 0 {
		return time.Second
	}
	return max(e.options.ReconnectDelay, 250*time.Millisecond)
}

// setupRetryDelay backs off consecutive failed CONNECT attempts, preserving
// the configured initial delay (including explicitly longer delays).
func (e *Tunnel) setupRetryDelay(failures uint8) time.Duration {
	delay := e.retryDelay()
	limit := max(delay, 30*time.Second)
	for i := uint8(1); i < failures && delay < limit; i++ {
		if delay > limit/2 {
			return limit
		}
		delay *= 2
	}
	return delay
}

func (e *Tunnel) handshakeTimeout() time.Duration {
	if e.options.HandshakeTimeout <= 0 {
		return 20 * time.Second
	}
	return e.options.HandshakeTimeout
}

func (e *Tunnel) waitUntil(when time.Time) error {
	if err := e.ctx.Err(); err != nil {
		return err
	}
	if delay := time.Until(when); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-e.ctx.Done():
			return e.ctx.Err()
		case <-timer.C:
		}
	}
	return e.ctx.Err()
}

func (e *Tunnel) sendPackets() {
	defer e.workers.Done()
	bufs := [][]byte{make([]byte, connectIPMTU)}
	sizes := make([]int, 1)
	for e.ctx.Err() == nil {
		count, err := e.device.Read(bufs, sizes, 0)
		if err != nil {
			if e.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			e.logger.ErrorContext(e.ctx, "MASQUE device read: ", diagnosticError(err, nil, "data"))
			if e.waitUntil(time.Now().Add(e.retryDelay())) != nil {
				return
			}
			continue
		}
		if count != 1 || sizes[0] <= 0 || sizes[0] > len(bufs[0]) {
			continue
		}
		packet := bufs[0][:sizes[0]]
		if validateIPPacket(packet) != nil {
			continue
		}
		if (packet[0]>>4 == 4 && packet[8] <= 1) || (packet[0]>>4 == 6 && packet[7] <= 1) {
			continue
		}
		session, err := e.getSession()
		if err != nil {
			return
		}
		icmp, err := session.conn.WritePacket(packet)
		if err != nil {
			e.invalidate(session, err)
			continue
		}
		if len(icmp) == 0 && !session.sent {
			session.sent = true
			e.firstData(session, false)
		}
		if len(icmp) > 0 && e.isCurrent(session) {
			if _, err = e.device.Write([][]byte{icmp}, 0); err != nil && e.ctx.Err() == nil {
				e.logger.ErrorContext(e.ctx, "MASQUE device write ICMP: ", diagnosticError(err, nil, "data"))
			}
		}
	}
}

func (e *Tunnel) receivePackets() {
	defer e.workers.Done()
	for e.ctx.Err() == nil {
		session, err := e.getSession()
		if err != nil {
			return
		}
		packet, err := session.conn.ReadPacket()
		if err != nil {
			e.invalidate(session, err)
			continue
		}
		if e.ctx.Err() != nil {
			return
		}
		if !e.isCurrent(session) {
			continue
		}
		if validateIPPacket(packet) != nil {
			continue
		}
		if written, writeErr := e.device.Write([][]byte{packet}, 0); writeErr != nil {
			err = writeErr
			if e.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			e.logger.ErrorContext(e.ctx, "MASQUE device write: ", diagnosticError(err, nil, "data"))
			if e.waitUntil(time.Now().Add(e.retryDelay())) != nil {
				return
			}
		} else if written > 0 && !session.received {
			session.received = true
			e.firstData(session, true)
		}
	}
}

func (e *Tunnel) getSession() (*tunnelSession, error) {
	// Only one attempt may be in flight, but state and shutdown do not need this lock.
	e.connectMu.Lock()
	defer e.connectMu.Unlock()
	for {
		if err := e.ctx.Err(); err != nil {
			return nil, err
		}
		// Never start another CONNECT until the retired socket is closed.
		e.retireMu.Lock()
		e.stateMu.Lock()
		if paused := e.paused; paused != nil {
			e.stateMu.Unlock()
			e.retireMu.Unlock()
			e.connectMu.Unlock()
			select {
			case <-paused:
			case <-e.ctx.Done():
			}
			e.connectMu.Lock()
			continue
		}
		if e.hd5Err != nil {
			network := e.networkCtx
			e.stateMu.Unlock()
			e.retireMu.Unlock()
			e.connectMu.Unlock()
			select {
			case <-network.Done():
			case <-e.ctx.Done():
			}
			e.connectMu.Lock()
			continue
		}
		if e.networkCtx == nil {
			e.networkCtx, e.networkCancel = context.WithCancel(e.ctx)
		}
		networkCtx := e.networkCtx
		current, when := e.session, e.nextAttempt
		e.stateMu.Unlock()
		e.retireMu.Unlock()
		if current != nil {
			return current, nil
		}
		if delay := time.Until(when); delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-networkCtx.Done():
			case <-timer.C:
			}
			timer.Stop()
		}
		if networkCtx.Err() != nil {
			continue
		}
		// In auto mode each transport has its own bounded handshake. Do not
		// let the primary consume the fallback's time budget.
		var connectCtx context.Context
		var cancel context.CancelFunc
		if e.options.HTTP2Fallback != nil {
			connectCtx, cancel = context.WithCancel(networkCtx)
		} else {
			connectCtx, cancel = context.WithTimeout(networkCtx, e.handshakeTimeout())
		}
		if !e.beginSetup(networkCtx) {
			cancel()
			continue
		}
		closer, conn, rsp, err := e.connect(connectCtx)
		if err == nil && connectCtx.Err() != nil {
			err = connectCtx.Err()
		}
		cancel()
		if err == nil && (rsp == nil || rsp.StatusCode != http.StatusOK || conn == nil || closer == nil) {
			err = errors.New("MASQUE CONNECT did not return a complete HTTP 200 session")
		}
		if err == nil {
			s := &tunnelSession{conn: conn, closer: closer}
			e.stateMu.Lock()
			if e.ctx.Err() == nil && networkCtx.Err() == nil {
				e.session = s
				e.diagnostics.publish(rsp)
				if hd, ok := closer.(*hd5Published); ok {
					hd.trace.event("DIRECT_ACTIVE", "OK")
					close(e.hd5Wait)
				}
				e.setupFailures = 0
				e.nextAttempt = time.Time{}
				e.stateMu.Unlock()
				e.logger.NoticeContext(e.ctx, "MASQUE CONNECT-IP session established")
				return s, nil
			}
			e.stateMu.Unlock()
			_ = s.close()
			if e.ctx.Err() != nil {
				return nil, e.ctx.Err()
			}
			continue
		}
		if closer != nil {
			_ = closer.Close()
		}
		if conn != nil {
			_ = conn.Close()
		}
		if e.ctx.Err() != nil {
			return nil, e.ctx.Err()
		}
		category := diagnosticError(err, rsp, "setup")
		e.stateMu.Lock()
		if networkCtx.Err() != nil {
			e.stateMu.Unlock()
			continue
		}
		e.diagnostics.running = false
		if e.diagnostics.value.LastErrorStage == "" || e.diagnostics.value.ConnectStatus == http.StatusOK {
			e.diagnostics.value.LastError = category
			e.diagnostics.value.LastErrorStage = "setup"
		}
		if e.options.Handshake != nil {
			e.hd5Err = err
			close(e.hd5Wait)
			e.stateMu.Unlock()
			continue
		}
		if e.setupFailures < 8 {
			e.setupFailures++
		}
		delay := e.setupRetryDelay(e.setupFailures)
		e.nextAttempt = time.Now().Add(delay)
		e.stateMu.Unlock()
		e.logger.ErrorContext(e.ctx, "MASQUE connection attempt failed; retry in ", delay, " error=", category)
	}
}

func (e *Tunnel) invalidate(session *tunnelSession, cause error) {
	category := diagnosticError(cause, nil, "data")
	e.retireMu.Lock()
	defer e.retireMu.Unlock()
	e.stateMu.Lock()
	if e.session != session {
		e.stateMu.Unlock()
		return
	}
	e.session = nil
	e.resetHD5Locked()
	e.diagnostics.detached()
	e.diagnostics.value.LastError = category
	e.diagnostics.value.LastErrorStage = "data"
	e.nextAttempt = time.Now().Add(e.retryDelay())
	e.stateMu.Unlock()
	_ = session.close()
	if e.options.Handshake != nil {
		e.hd5Signal("RECONNECT", "DATA_LOSS")
	}
	if e.ctx.Err() == nil {
		e.logger.ErrorContext(e.ctx, "MASQUE session failed: ", category)
	}
}
