package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/common/wgbudget"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
)

// HandshakeDetour borrows a single UDP socket, never its owner's tunnel.
type HandshakeDetour struct {
	Helper   func(context.Context, M.Socksaddr) (net.PacketConn, error)
	ProbeDNS netip.Addr
	Timeout  time.Duration
}

type detourLifecycle struct {
	events        sync.Mutex
	started, last time.Time
	terminated    bool
	ctx           context.Context
	cancel        context.CancelFunc
	once          sync.Once
	err           error
	bind          *detourBind
}

func validateDetour(o EndpointOptions) error {
	h := o.NFHandshakeDetour
	if h == nil {
		return nil
	}
	vpn, protected := o.Dialer.(*hdvpn.Sockets)
	switch {
	case (runtime.GOOS != "linux" && !(hdvpn.Enabled && protected && vpn != nil)) || !tun.WithGVisor:
		return errors.New("nf_handshake_detour requires Linux or a protected HD3 Android VpnService and with_gvisor")
	case h.Helper == nil || o.Dialer == nil || o.Context == nil || h.Timeout < time.Second || h.Timeout > 30*time.Second:
		return errors.New("nf_handshake_detour requires a helper, direct dialer and 1s..30s timeout")
	case o.System || o.ListenPort != 0 || len(o.Peers) != 1 || (o.Transport != "" && o.Transport != TransportUDP) || o.Amnezia != nil || o.NFAWGAdaptiveRecovery:
		return errors.New("nf_handshake_detour requires one plain userspace WireGuard UDP peer without listen_port")
	case o.NFHasDetour || o.NFChainPeerCounter != "" || o.ChainCounter != nil || o.NFLazyBuild || o.NFManagedClient || o.NFIdleSuspend != 0 || o.NFIdleTeardown != 0 || wgbudget.FromContext(o.Context) != nil || o.NFHandshakeRecovery || o.AndroidSocketControl != nil:
		return errors.New("nf_handshake_detour conflicts with chain, lazy, idle, budget or native recovery")
	}
	p := o.Peers[0]
	a := p.Endpoint.Addr
	if !a.Is4() || !(a.IsGlobalUnicast() || a.IsLoopback()) || p.Endpoint.Fqdn != "" || p.Endpoint.Port == 0 || len(p.Reserved) != 0 {
		return errors.New("nf_handshake_detour requires fixed IPv4 peer:port without reserved bytes")
	}
	local4, covered := false, false
	for _, addr := range o.Address {
		if addr.Addr() == h.ProbeDNS {
			return errors.New("nf_handshake_detour probe_dns cannot be local")
		}
		local4 = local4 || addr.Addr().Is4()
	}
	for _, prefix := range p.AllowedIPs {
		covered = covered || prefix.Contains(h.ProbeDNS)
	}
	if !local4 || !covered || !h.ProbeDNS.Is4() || !h.ProbeDNS.IsPrivate() {
		return errors.New("nf_handshake_detour requires tunnel IPv4 and private probe_dns in peer allowed_ips")
	}
	return nil
}

func newDetour(o EndpointOptions) *detourLifecycle {
	if o.NFHandshakeDetour == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(o.Context)
	return &detourLifecycle{ctx: ctx, cancel: cancel, err: net.ErrClosed}
}

// Only constant event names enter the log. Never forward errors or endpoints.
func (e *Endpoint) detourEvent(stage string) {
	h := e.hd
	h.events.Lock()
	defer h.events.Unlock()
	if h.terminated {
		return
	}
	now := time.Now()
	if h.started.IsZero() {
		h.started = now
		h.last = now
	}
	if stage == "CLOSED" {
		h.terminated = true
	}
	e.options.Logger.Info("HD3 stage=", stage, " stage_ms=", now.Sub(h.last).Milliseconds(), " total_ms=", now.Sub(h.started).Milliseconds())
	h.last = now
}

func (e *Endpoint) stopDetour() error {
	e.detourEvent("NETWORK_CHANGED")
	_ = e.Close()
	return errors.New("handshake detour: network changed, restart required")
}

// StartDetour is single-shot. Close cancels before joining. No endpoint or
// WireGuard state lock is held across the helper, DNS or socket operations.
func (e *Endpoint) StartDetour(parent context.Context) error {
	h := e.hd
	if h == nil {
		return errors.New("handshake detour disabled")
	}
	h.once.Do(func() {
		ctx, cancel := context.WithTimeout(h.ctx, e.options.NFHandshakeDetour.Timeout)
		defer cancel()
		stop := context.AfterFunc(parent, cancel)
		defer stop()
		if err := parent.Err(); err != nil {
			h.err = err
			return
		}
		e.detourEvent("WARP_CONNECT")
		h.err = e.transition(ctx)
		if h.err != nil {
			switch {
			case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(h.err, context.DeadlineExceeded):
				e.detourEvent("TIMEOUT")
			case parent.Err() != nil:
				e.detourEvent("CANCELLED")
			default:
				e.detourEvent("FAILED")
			}
		} else {
			e.detourEvent("DIRECT_ACTIVE")
		}
	})
	if h.err != nil {
		_ = e.Close()
		return h.err
	}
	if h.ctx.Err() != nil {
		return net.ErrClosed
	}
	return nil
}

func (e *Endpoint) transition(ctx context.Context) error {
	h, opt := e.hd, e.options.NFHandshakeDetour
	dest := e.options.Peers[0].Endpoint
	helper, err := opt.Helper(ctx, dest)
	if err != nil {
		return fmt.Errorf("handshake detour: acquire MASQUE socket: %w", err)
	}
	b := newDetourBind(dest.AddrPort(), helper, h.cancel)
	h.bind = b
	// Timeouts must interrupt blocked writes even while Device.Down waits
	// for a sender. Stop and join the abort callback before publication.
	aborted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { b.shutdown(); close(aborted) })
	defer func() {
		if !b.isCommitted() {
			b.shutdown()
		}
		e.tracePaths("FINISH")
	}()
	e.detourEvent("WG_HANDSHAKE")
	if err = e.startTransport(); err != nil {
		return err
	}
	if err = e.prove(ctx, "HELPER", &b.via); err != nil {
		return fmt.Errorf("handshake detour: helper proof: %w", err)
	}
	peer := e.allowedIPs.LookupFromPacket(netip.Addr{}, opt.ProbeDNS, nil)
	if peer == nil || peer.NFSessionGeneration() != 1 {
		return errors.New("handshake detour: unstable initial session")
	}
	e.detourEvent("DIRECT_PROBE")
	direct, err := e.options.Dialer.ListenPacket(ctx, dest)
	if err != nil {
		return fmt.Errorf("handshake detour: direct socket: %w", err)
	}
	if err = b.selectDirect(direct); err != nil {
		return err
	}
	for i := 0; i < 2; i++ {
		if i != 0 {
			// Drain delayed roaming updates before an independent second proof.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		if err = e.prove(ctx, [...]string{"DIRECT1", "DIRECT2"}[i], &b.raw); err != nil {
			return fmt.Errorf("handshake detour: direct proof %d: %w", i+1, err)
		}
		if peer.NFSessionGeneration() != 1 {
			return errors.New("handshake detour: rekey before confirmation")
		}
	}
	e.detourEvent("SESSION_CONFIRMED")
	if err = b.releaseHelper(); err != nil {
		return fmt.Errorf("handshake detour: release helper: %w", err)
	}
	e.detourEvent("HELPER_SOCKET_RELEASED")
	if !stop() {
		<-aborted
		return ctx.Err()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil || b.stopped || peer.NFSessionGeneration() != 1 {
		return errors.New("handshake detour: stale confirmation")
	}
	b.committed = true
	e.packetDevice.Store(e.device)
	e.transportReady.Store(true)
	context.AfterFunc(h.ctx, func() { b.shutdown(); _ = e.Close() })
	return nil
}

func (b *detourBind) isCommitted() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.committed
}

// Only the private, connected gVisor socket is used. A fresh unpredictable
// question is generated AFTER old-path admission stops, so queued datagrams
// cannot satisfy a new proof. No system resolver or user name is involved.
func (e *Endpoint) challenge(ctx context.Context) error {
	return e.prove(ctx, "", nil)
}

func (e *Endpoint) prove(ctx context.Context, phase string, path *detourPath) (result error) {
	started := time.Now()
	writes, reads := 0, 0
	op := "OPEN"
	verdict := "NONE"
	var baseline uint64
	if path != nil {
		baseline = path.data.Load()
		defer func() {
			state := proofContext(ctx)
			e.options.Logger.Info(fmt.Sprintf("HD43 dns=%s op=%s writes=%d reads=%d check=%s io=%s context=%s ms=%d", phase, op, writes, reads, verdict, ioClass(result), state, time.Since(started).Milliseconds()))
			e.tracePaths(phase)
			// Report a read interrupted by the overall deadline consistently.
			// Do not propagate a net.OpError containing inner socket addresses.
			if state == "DEADLINE" {
				result = context.DeadlineExceeded
			} else if ctx.Err() != nil {
				result = ctx.Err()
			} else if result != nil {
				result = fmt.Errorf("inner DNS %s %s %s", op, ioClass(result), verdict)
			}
		}()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	dst := M.SocksaddrFrom(e.options.NFHandshakeDetour.ProbeDNS, 53)
	c, err := e.tunDevice.DialContext(ctx, "udp", dst)
	if err != nil {
		return err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, bounded := ctx.Deadline()
	op = "DEADLINE"
	if err = c.SetDeadline(deadline); err != nil {
		return err
	}
	op = "BUILD"
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return err
	}
	q := new(dns.Msg).SetQuestion(hex.EncodeToString(nonce[:])+".invalid.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		return err
	}

	// One UDP datagram may be lost during initial setup or peer roaming.
	// Retry the same logical question at most once on this connected socket.
	// Never carry a nonce, socket or reply over a path/proof boundary.
	retry := path != nil && bounded && time.Until(deadline) > 3*time.Second
	if retry {
		if err = c.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
	}
	send := func() error {
		op = "WRITE"
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := c.Write(wire)
		if err != nil {
			return err
		}
		if n != len(wire) {
			return io.ErrShortWrite
		}
		writes++
		return nil
	}
	if err = send(); err != nil {
		return err
	}
	var buf [4096]byte
	op = "READ"
	n, err := c.Read(buf[:])
	if retry && n == 0 && ioClass(err) == "TIMEOUT" && proofContext(ctx) == "LIVE" {
		if err = c.SetReadDeadline(deadline); err != nil {
			return err
		}
		peer := e.allowedIPs.LookupFromPacket(netip.Addr{}, e.options.NFHandshakeDetour.ProbeDNS, nil)
		// A slow handshake may still have the original request staged. Keep
		// waiting without sending anything if no data crossed the chosen path.
		if peer != nil && peer.NFSessionGeneration() == 1 && path.data.Load() > baseline && pathCode(&path.fault) == "NONE" {
			e.tracePaths(phase + "_WAIT")
			if err = send(); err != nil {
				return err
			}
		}
		op = "READ"
		n, err = c.Read(buf[:])
	}
	if err != nil {
		return err
	}
	reads++
	op = "VALIDATE"
	verdict = validateInnerDNS(buf[:n], q)
	if verdict != "OK" {
		return errors.New("unconfirmed inner DNS exchange")
	}
	return ctx.Err()
}

func validateInnerDNS(data []byte, q *dns.Msg) string {
	var r dns.Msg
	switch {
	case r.Unpack(data) != nil:
		return "FORMAT"
	case !r.Response || r.Opcode != dns.OpcodeQuery:
		return "HEADER"
	case r.Id != q.Id:
		return "ID"
	case r.Truncated:
		return "TRUNCATED"
	case r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError:
		return "RCODE"
	case len(r.Question) != 1 || r.Question[0] != q.Question[0]:
		return "QUESTION"
	default:
		return "OK"
	}
}
