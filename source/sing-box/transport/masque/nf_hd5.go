package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type HandshakeOptions struct {
	Helper        N.Dialer
	Bootstrap     *net.TCPAddr
	Warmup, Early bool
}

const hd5URI = "https://cloudflareaccess.com"

type hd5Trace struct {
	start, last     time.Time
	emit            func(string)
	attempt         int
	mu              sync.Mutex
	via, raw        hd5Counts
	helper, primary string
}

func (t *hd5Trace) event(stage, reason string) { t.detail(stage, reason, "") }

func (t *hd5Trace) detail(stage, reason, suffix string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	switch stage {
	case "HELPER_CONNECT":
		t.helper = "CONNECTING"
		t.primary = "WAITING"
	case "HELPER_READY":
		t.helper = "TCP"
	case "TEMPORARY_H2_READY":
		t.helper = "H2"
	case "H3_AUTHENTICATED":
		t.primary = "QUIC"
	case "MIGRATION_CONFIRMED":
		t.primary = "MOVED"
	case "DATA_PLANE_VERIFIED":
		t.primary = "VERIFIED"
	case "TEMPORARY_H2_RELEASED", "TEMPORARY_H2_CLEANUP":
		t.helper = "RELEASED"
	case "CLOSED":
		t.primary = "CLOSED"
	}
	t.emit(fmt.Sprintf("HD5 stage=%s ms=%d total_ms=%d attempt=%d reason=%s helper=%s main=%s via_tx=%d via_rx=%d direct_tx=%d direct_rx=%d max_rx=%d", stage, now.Sub(t.last).Milliseconds(), now.Sub(t.start).Milliseconds(), t.attempt, reason, t.helper, t.primary, t.via.tx.Load(), t.via.rx.Load(), t.raw.tx.Load(), t.raw.rx.Load(), t.raw.largest.Load()) + suffix)
	t.last = now
}

type hd5Helper struct {
	N.Dialer
	trace *hd5Trace
}

func (h hd5Helper) DialContext(ctx context.Context, network string, dst M.Socksaddr) (net.Conn, error) {
	c, err := h.Dialer.DialContext(ctx, network, dst)
	if err == nil {
		h.trace.event("HELPER_READY", "OK")
	}
	return c, err
}

type hd5Failure string

func (e hd5Failure) Error() string { return "HD5 " + string(e) }

func (t *Tunnel) hd5Connect(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
	start := time.Now()
	for attempt := 1; ; attempt++ {
		trace := &hd5Trace{start: start, last: time.Now(), attempt: attempt, helper: "WAITING", primary: "WAITING", emit: func(row string) { t.logger.Info(row) }}
		if attempt > 1 {
			trace.event("RECONNECT", "REOPEN")
		}
		measure := t.beginAttempt(false)
		closer, pipe, rsp, err := t.hd5Attempt(ctx, trace)
		t.endAttempt(&measure, rsp, err)
		if err == nil {
			return closer, pipe, rsp, nil
		}
		reason := "SETUP"
		var failure hd5Failure
		if errors.As(err, &failure) {
			reason = string(failure)
		}
		terminal := "FAILED"
		if proofDeadline, ok := ctx.Deadline(); errors.Is(ctx.Err(), context.DeadlineExceeded) || (ok && !time.Now().Before(proofDeadline)) {
			terminal = "TIMEOUT"
		} else if ctx.Err() != nil {
			reason = "CANCELLED"
		}
		trace.event(terminal, reason)
		trace.event("CLOSED", reason)
		deadline, bounded := ctx.Deadline()
		if ctx.Err() != nil || attempt == 2 || reason == "POLICY" || reason == "PEER_MIGRATION_DISABLED" || reason == "ADD_PATH_ROLE" || reason == "UNDERLAY_CHANGED" || reason == "TLS" || reason == "RELEASE" || (bounded && time.Until(deadline) < 3*time.Second) {
			return nil, nil, nil, hd5Failure(reason)
		}
		select {
		case <-ctx.Done():
			return nil, nil, nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (t *Tunnel) hd5Attempt(ctx context.Context, tr *hd5Trace) (io.Closer, IpConn, *http.Response, error) {
	fail := func(code string) (io.Closer, IpConn, *http.Response, error) { return nil, nil, nil, hd5Failure(code) }
	o := t.options
	h := o.Handshake
	target, ok := o.Endpoint.(*net.UDPAddr)
	var local netip.Addr
	for _, a := range o.Address {
		if a.Addr().Is4() {
			local = a.Addr()
			break
		}
	}
	if !ok || target == nil || !target.AddrPort().Addr().Unmap().Is4() || !local.Is4() || h.Helper == nil || h.Bootstrap == nil || o.UseHTTP2 || o.HTTP2Fallback != nil || o.System {
		return fail("POLICY")
	}
	peer := netip.AddrPortFrom(target.AddrPort().Addr().Unmap(), uint16(target.Port))
	network := hd5Watch(o.Dialer)
	if network() == "CHANGED" {
		return fail("UNDERLAY_CHANGED")
	}
	tr.event("HELPER_CONNECT", "OK")
	closeH2, h2, response, err := ConnectTunnelH2(ctx, hd5Helper{h.Helper, tr}, o.TLSConfig, h.Bootstrap, hd5URI)
	if err != nil || response == nil || response.StatusCode != 200 {
		if closeH2 != nil {
			_ = closeH2.Close()
		}
		return fail("H2_CONNECT")
	}
	tr.event("TEMPORARY_H2_READY", "OK")
	old := &hd5Carrier{src: netip.AddrPortFrom(local, hd5Port()), dst: peer, stream: h2, stats: &tr.via, done: make(chan struct{})}
	var release sync.Once
	var releaseErr error
	old.release = func(verified bool) error {
		release.Do(func() {
			releaseErr = closeH2.Close()
			switch {
			case releaseErr != nil:
				tr.event("RELEASE_FAILED", "RELEASE")
			case verified:
				tr.event("TEMPORARY_H2_RELEASED", "OK")
			default:
				tr.event("TEMPORARY_H2_CLEANUP", "ABORTED")
			}
		})
		return releaseErr
	}
	keep := false
	defer func() {
		if !keep {
			_ = old.Close()
		}
	}()
	// Closing the private stream unblocks both H2 capsule IO directions.
	stopOld := context.AfterFunc(ctx, func() { _ = old.Close() })
	defer stopOld()
	via := &quic.Transport{Conn: old, ConnectionIDLength: 8}
	var line *quic.Transport
	var direct *hd5Direct
	// Transport.Close calls init even on an unused transport.
	var lineUsed bool
	var main *quic.Conn
	var end io.Closer
	closeAll := sync.OnceValue(func() error {
		// Unblock any pending bootstrap write before joining QUIC.
		releaseErr := old.Close()
		if end != nil {
			_ = end.Close()
		} else if main != nil {
			_ = main.CloseWithError(0, "done")
		}
		_ = via.Close()
		if lineUsed {
			_ = line.Close()
		}
		if direct != nil {
			_ = direct.Close()
		}
		return releaseErr
	})
	defer func() {
		if !keep {
			_ = closeAll()
		}
	}()
	client := o.TLSConfig.Clone()
	client.SetNextProtos([]string{http3.NextProtoH3})
	config, err := client.STDConfig()
	if err != nil {
		return fail("TLS")
	}
	config = config.Clone()
	config.ClientSessionCache = nil
	config.SessionTicketsDisabled = true
	config.MinVersion = tls.VersionTLS13
	qconf := tunnelQUICConfig(o.UDPKeepalivePeriod, 0)
	qconf.InitialPacketSize = 1200
	var params hd5Params
	qconf.Tracer = params.tracer
	dst := net.UDPAddrFromAddrPort(peer)
	tr.event("H3_HANDSHAKE", "OK")
	main, err = via.Dial(ctx, dst, config, qconf)
	if err != nil || !main.ConnectionState().TLS.HandshakeComplete || main.ConnectionState().TLS.NegotiatedProtocol != http3.NextProtoH3 {
		return fail("H3_HANDSHAKE")
	}
	tr.detail("H3_AUTHENTICATED", "OK", params.summary(main.ConnectionState()))
	// Only the authenticated peer of this connection can prohibit the move.
	// HD5 keeps the original server address. Merely receiving a preferred
	// address does not mean we have acted on it (RFC 9000 sections 9, 18.2).
	remote := params.peer.Load()
	if remote != nil && remote.disabled {
		tr.event("MIGRATION_BLOCKED", "PEER_MIGRATION_DISABLED")
		return fail("PEER_MIGRATION_DISABLED")
	}
	// No direct socket, H3 CONNECT-IP, warm-up or probe on policy refusal.
	// If telemetry is unavailable, AddPath still enforces peer policy.
	raw, err := o.Dialer.DialContext(ctx, "udp", M.SocksaddrFromNetIP(peer))
	if err != nil {
		return fail("DIRECT_SOCKET")
	}
	direct = &hd5Direct{PacketConn: bufio.NewUnbindPacketConn(raw), stats: &tr.raw, peer: peer, switched: make(chan struct{})}
	socket := hd5Socket(raw, peer)
	netState := network()
	socketInfo := " socket=" + socket + " network=" + netState
	if socket != "CONNECTED" || netState == "CHANGED" {
		reason := "DIRECT_SOCKET"
		if netState == "CHANGED" {
			reason = "UNDERLAY_CHANGED"
		}
		tr.detail("DIRECT_SOCKET_FAILED", reason, socketInfo)
		return fail(reason)
	}
	tr.detail("DIRECT_SOCKET_READY", "OK", socketInfo)
	line = &quic.Transport{Conn: direct, ConnectionIDLength: 8}
	if o.CongestionControl != nil {
		main.SetCongestionControl(o.CongestionControl(main))
	}
	var pipe IpConn
	var rsp *http.Response
	connect := func() bool {
		end, pipe, rsp, err = completeH3(ctx, old, main, hd5URI, h3ExchangeOptions{timeout: o.HandshakeTimeout}, func(string) {})
		if err != nil {
			return false
		}
		tr.event("H3_CONNECT_IP", "OK")
		return true
	}
	if !h.Early {
		if !connect() {
			return fail("H3_CONNECT")
		}
		// ReceivedSettings closes BEFORE the HTTP/3 reader calls ConnectionState.
		// The first delivered datagram synchronizes with the end of that call.
		// Do not race the outgoing path change against the SETTINGS reader.
		q, err := hd5Query(local, false)
		if err != nil || !hd5Verify(ctx, pipe, q, closeAll, nil) {
			return fail("BOOTSTRAP_PROBE")
		}
		tr.event("BOOTSTRAP_PROBE_OK", "OK")
	}
	socket, netState = hd5Socket(raw, peer), network()
	socketInfo = " socket=" + socket + " network=" + netState
	if netState == "CHANGED" {
		tr.detail("MIGRATION_BLOCKED", "UNDERLAY_CHANGED", socketInfo)
		return fail("UNDERLAY_CHANGED")
	}
	if socket != "CONNECTED" {
		tr.detail("MIGRATION_BLOCKED", "DIRECT_SOCKET", socketInfo)
		return fail("DIRECT_SOCKET")
	}
	if ctx.Err() != nil || main.Context().Err() != nil {
		return fail("SESSION_CLOSED")
	}
	transport := "NEW"
	if h.Warmup && remote != nil && !remote.disabled {
		tr.event("WARMUP_BEGIN", "OK")
		warmCtx, cancel := context.WithTimeout(ctx, time.Second)
		warmConf := qconf.Clone()
		warmConf.Tracer = nil
		lineUsed = true
		warm, err := line.Dial(warmCtx, dst, config.Clone(), warmConf)
		cancel()
		if err != nil {
			return fail("WARMUP")
		}
		auth := warm.ConnectionState().TLS
		_ = warm.CloseWithError(0, "done")
		if !auth.HandshakeComplete || auth.NegotiatedProtocol != http3.NextProtoH3 {
			return fail("TLS")
		}
		transport = "WARM"
		tr.event("WARMUP_COMPLETE", "OK")
		if network() == "CHANGED" {
			return fail("UNDERLAY_CHANGED")
		}
	}
	tr.detail("MIGRATION_BEGIN", "OK", socketInfo+" transport="+transport)
	before := tr.raw.rx.Load()
	path, err := main.AddPath(line)
	if err != nil {
		reason := hd5AddReason(err)
		if reason != "PEER_MIGRATION_DISABLED" && reason != "ADD_PATH_ROLE" {
			transport = "INIT_FAILED"
		}
		tr.detail("ADD_PATH_FAILED", reason, " transport="+transport)
		return fail(reason)
	}
	lineUsed = true
	tr.detail("ADD_PATH_OK", "OK", " transport=READY")
	if network() == "CHANGED" {
		return fail("UNDERLAY_CHANGED")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	stop := context.AfterFunc(main.Context(), cancel)
	err = path.Probe(probeCtx)
	stop()
	cancel()
	if err != nil || tr.raw.rx.Load() <= before {
		// The entire session is retired on failure. Closing a path
		// separately can race the connection's retired CID manager.
		return fail("PATH_RESPONSE")
	}
	tr.event("DIRECT_RX_CONFIRMED", "OK")
	if network() == "CHANGED" {
		return fail("UNDERLAY_CHANGED")
	}
	if err = path.Switch(); err != nil {
		return fail("SWITCH")
	}
	// Do not admit a late answer from the old route as direct proof.
	old.forward.Store(direct)
	old.muted.Store(true)
	if h.Early {
		// Switch is queued on the QUIC event loop. Wake it using an HTTP/3
		// reserved unidirectional stream (0x21). Wait for the new sender
		// before HTTP/3 can inspect ConnectionState. No application data.
		direct.pending.Store(true)
		wake, err := main.OpenUniStream()
		if err != nil {
			return fail("SWITCH")
		}
		_ = wake.SetWriteDeadline(time.Now().Add(time.Second))
		if _, err = wake.Write([]byte{0x21}); err != nil || wake.Close() != nil {
			return fail("SWITCH")
		}
		select {
		case <-ctx.Done():
			return fail("CANCELLED")
		case <-main.Context().Done():
			return fail("SWITCH")
		case <-time.After(time.Second):
			return fail("SWITCH")
		case <-direct.switched:
		}
	}
	tr.event("MIGRATION_CONFIRMED", "OK")
	if h.Early && !connect() {
		return fail("H3_EARLY_CONNECT")
	}
	for _, large := range []bool{false, true} {
		question, err := hd5Query(local, large)
		if err != nil {
			return fail("DNS_BUILD")
		}
		if !hd5Verify(ctx, pipe, question, closeAll, direct) {
			if large {
				return fail("PADDED_PROBE")
			}
			return fail("DIRECT_PROBE")
		}
		if large {
			tr.event("PADDED_PROBE_OK", "OK")
		} else {
			tr.event("DIRECT_PROBE_OK", "OK")
		}
	}
	if network() == "CHANGED" {
		return fail("UNDERLAY_CHANGED")
	}
	if !stopOld() || ctx.Err() != nil || main.Context().Err() != nil {
		return fail("CANCELLED")
	}
	tr.event("DATA_PLANE_VERIFIED", "OK")
	if err = old.release(true); err != nil {
		return fail("RELEASE")
	}
	if ctx.Err() != nil || main.Context().Err() != nil {
		return fail("CANCELLED")
	}
	keep = true
	return &hd5Published{closerFunc(sync.OnceValue(func() error { err := closeAll(); tr.event("CLOSED", "OK"); return err })), tr}, pipe, rsp, nil
}

// No reader survives publication. Retry a lost question once on the same
// connection. Closing the transport on expiry wakes blocked reads and writes.
func hd5Verify(parent context.Context, p IpConn, q hd5Question, closeAll func() error, direct *hd5Direct) bool {
	var tx, rx uint64
	if direct != nil {
		tx, rx = direct.stats.tx.Load(), direct.stats.rx.Load()
	}
	ctx, cancel := context.WithTimeout(parent, 2500*time.Millisecond)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = closeAll() })
	defer stop()
	sent := make(chan bool, 1)
	done := make(chan struct{})
	go func() {
		ok := true
		defer func() { sent <- ok }()
		for i := 0; i < 2; i++ {
			icmp, err := p.WritePacket(q.packet)
			if err != nil || len(icmp) != 0 {
				ok = false
				_ = closeAll()
				return
			}
			if i == 0 {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				case <-time.After(time.Second):
				}
			}
		}
	}()
	valid := false
	for ctx.Err() == nil {
		b, err := p.ReadPacket()
		if err != nil {
			break
		}
		if q.accepts(b) {
			valid = true
			break
		}
	}
	close(done)
	if !<-sent || !valid {
		return false
	}
	if direct != nil && (direct.stats.rx.Load() <= rx || !direct.sentSince(ctx, tx)) {
		return false
	}
	return stop() && ctx.Err() == nil
}
