package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"encoding/binary"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/yosida95/uritemplate/v3"
)

type (
	DialContext  func(ctx context.Context, network, address string) (net.Conn, error)
	ListenPacket func(network string, address string) (net.PacketConn, error)
)

type IpConn interface {
	ReadPacket() (b []byte, err error)
	WritePacket(b []byte) (icmp []byte, err error)
	Close() error
}

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

type quicIpConn struct {
	conn      *connectip.Conn
	buf       []byte
	closeOnce sync.Once
	closeErr  error
}

func newQuicIpConn(conn *connectip.Conn) *quicIpConn {
	return &quicIpConn{
		conn: conn,
		buf:  make([]byte, 0xFFFF),
	}
}

func (c *quicIpConn) ReadPacket() ([]byte, error) {
	for {
		n, err := c.conn.ReadPacket(c.buf, true)
		if err != nil {
			return nil, err
		}
		if err := validateIPPacket(c.buf[:n]); err == nil {
			return c.buf[:n], nil
		}
	}
}

func (c *quicIpConn) WritePacket(b []byte) (icmp []byte, err error) {
	if err := validateIPPacket(b); err != nil {
		return nil, nil
	}
	return c.conn.WritePacket(append([]byte(nil), b...))
}

func (c *quicIpConn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.conn.Close() })
	return c.closeErr
}

func ConnectTunnel(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, connectUri string, endpoint net.Addr, useHTTP2 bool, congestionControl func(conn *quic.Conn) congestion.CongestionControl) (io.Closer, IpConn, *http.Response, error) {
	return connectTunnel(ctx, dialer, tlsConfig, quicConfig, connectUri, endpoint, useHTTP2, congestionControl, nil)
}

// H3 exchange is bounded separately from UDP/QUIC establishment. Keep the
// outer caller's deadline authoritative (in particular Auto's 3s budget).
const defaultH3ExchangeTimeout = 5 * time.Second

type h3ExchangeOptions struct {
	measure    *setupMeasurement
	timeout    time.Duration
	stage      func(string)
	diagnostic func(string)
}

func h3ExchangeTimeout(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	return defaultH3ExchangeTimeout
}

func connectTunnel(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, connectUri string, endpoint net.Addr, useHTTP2 bool, congestionControl func(conn *quic.Conn) congestion.CongestionControl, udpReady func(net.Addr), exchangeOptions ...h3ExchangeOptions) (io.Closer, IpConn, *http.Response, error) {
	var exchange h3ExchangeOptions
	if len(exchangeOptions) > 0 {
		exchange = exchangeOptions[0]
	}
	m := exchange.measure
	if useHTTP2 {
		h2Endpoint, ok := endpoint.(*net.TCPAddr)
		if !ok || h2Endpoint == nil {
			return nil, nil, nil, errors.New("missing HTTP/2 TCP endpoint")
		}
		return connectTunnelH2(ctx, dialer, tlsConfig, h2Endpoint, connectUri, m)
	}

	var trace *h3SetupTrace
	if exchange.diagnostic != nil {
		quicConfig, trace = withH3SetupTrace(quicConfig)
	}
	if m != nil && trace != nil {
		m.settings = trace.localSettings
	}
	ready := udpReady
	if m != nil {
		ready = func(addr net.Addr) {
			m.mark("quic")
			if udpReady != nil {
				udpReady(addr)
			}
		}
	}
	m.mark("udp")
	udpConn, conn, err := dialQUICWithMode(ctx, dialer, tlsConfig, quicConfig, endpoint, congestionControl, true, trace, ready)
	report := func(phase string) {
		if trace != nil {
			exchange.diagnostic(trace.summary(phase, conn))
		}
	}
	if trace != nil {
		defer trace.stop()
	}
	if err != nil {
		report("quic_failed")
		return nil, nil, nil, err
	}
	return completeH3(ctx, udpConn, conn, connectUri, exchange, report)
}

// Both ordinary H3 and HD5 use exactly the same SETTINGS, CONNECT and
// route advertisement checks on an already authenticated QUIC session.
func completeH3(ctx context.Context, udpConn net.PacketConn, conn *quic.Conn, connectUri string, exchange h3ExchangeOptions, report func(string)) (io.Closer, IpConn, *http.Response, error) {
	var err error
	m := exchange.measure
	m.mark("http_init")
	report("quic_ready")
	// Start the exchange budget only after authenticated QUIC is available.
	stage := func(s string) {
		if exchange.stage != nil {
			exchange.stage(s)
		}
	}
	stage("QUIC ready")
	ctx, cancel := context.WithTimeout(ctx, h3ExchangeTimeout(exchange.timeout))
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		_ = conn.CloseWithError(0, "handshake canceled")
	})
	tr := &http3.Transport{
		EnableDatagrams: true,
		AdditionalSettings: map[uint64]uint64{
			0x276: 1,
		},
		DisableCompression: true,
	}
	hconn := tr.NewClientConn(conn)

	// Match the dependency's SETTINGS wait, but identify this phase separately.
	// No request is sent until the peer's settings arrive.
	stage("waiting HTTP/3 SETTINGS")
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-hconn.Context().Done():
		err = context.Cause(hconn.Context())
	case <-hconn.ReceivedSettings():
		if !hconn.Settings().EnableDatagrams {
			err = errors.New("server did not enable HTTP/3 datagrams")
		}
	}
	if err != nil {
		report("settings_failed")
		stop()
		_ = conn.CloseWithError(0, "HTTP/3 SETTINGS failed")
		_ = tr.Close()
		_ = udpConn.Close()
		return nil, nil, nil, fmt.Errorf("MASQUE H3 HTTP/3 SETTINGS: %w", err)
	}
	report("settings_ready")
	stage("HTTP/3 SETTINGS ready")

	template, err := uritemplate.New(connectUri)
	if err != nil {
		stop()
		_ = tr.Close()
		_ = conn.CloseWithError(0, "invalid CONNECT URI")
		_ = udpConn.Close()
		return nil, nil, nil, err
	}
	additionalHeaders := http.Header{
		"User-Agent": []string{""},
	}
	stage("CONNECT-IP request/response")
	m.mark("connect_ip")
	ipConn, rsp, err := connectip.Dial(ctx, hconn, template, "cf-connect-ip", additionalHeaders, true)
	if err != nil {
		report("connect_failed")
		stop()
		_ = conn.CloseWithError(0, "connect-ip dial failed")
		_ = tr.Close()
		_ = udpConn.Close()
		if strings.Contains(err.Error(), "tls: access denied") {
			return nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
		}
		if ctx.Err() != nil && rsp == nil {
			err = errors.Join(ctx.Err(), err)
		}
		return nil, nil, rsp, fmt.Errorf("MASQUE H3 CONNECT-IP: %w", err)
	}
	if rsp == nil || rsp.StatusCode != http.StatusOK || ipConn == nil {
		stop()
		if ipConn != nil {
			_ = ipConn.Close()
		}
		_ = tr.Close()
		_ = conn.CloseWithError(0, "CONNECT rejected")
		_ = udpConn.Close()
		return nil, nil, rsp, errors.New("connect-ip: expected HTTP 200")
	}
	m.mark("ready")
	stage("CONNECT-IP HTTP 200; advertising routes")
	err = ipConn.AdvertiseRoute(ctx, []connectip.IPRoute{
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom4([4]byte{}),
			EndIP:      netip.AddrFrom4([4]byte{255, 255, 255, 255}),
		},
		{
			IPProtocol: 0,
			StartIP:    netip.AddrFrom16([16]byte{}),
			EndIP: netip.AddrFrom16([16]byte{
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
				255, 255, 255, 255,
			}),
		},
	})
	if err == nil {
		stopped := stop()
		if !stopped || ctx.Err() != nil {
			err = ctx.Err()
			if err == nil {
				err = context.Canceled
			}
		}
	}
	if err != nil {
		stop()
		_ = ipConn.Close()
		_ = tr.Close()
		_ = conn.CloseWithError(0, "CONNECT setup failed")
		_ = udpConn.Close()
		return nil, nil, rsp, fmt.Errorf("MASQUE H3 route advertisement: %w", err)
	}

	m.mark("established")
	report("connect_ready")
	stage("CONNECT-IP routes ready")
	wrapped := newQuicIpConn(ipConn)
	var closeOnce sync.Once
	closer := closerFunc(func() error {
		closeOnce.Do(func() {
			_ = conn.CloseWithError(0, "tunnel closed")
			_ = tr.Close()
			_ = udpConn.Close()
			_ = wrapped.Close()
		})
		return nil
	})
	return closer, wrapped, rsp, nil
}

func dialQUIC(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, endpoint net.Addr, congestionControl func(conn *quic.Conn) congestion.CongestionControl, udpReady ...func(net.Addr)) (net.PacketConn, *quic.Conn, error) {
	return dialQUICWithMode(ctx, dialer, tlsConfig, quicConfig, endpoint, congestionControl, false, nil, udpReady...)
}

// CONNECT-IP uses the LX single-use QUIC entry point and library-selected
// source CID. L4 retains the previous transport with its explicit 20-byte CID.
// Disable session resumption on the CONNECT-IP path: a fresh authenticated
// handshake is required, and the client must not send 0-RTT requests.
func dialQUICWithMode(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, quicConfig *quic.Config, endpoint net.Addr, congestionControl func(conn *quic.Conn) congestion.CongestionControl, connectIP bool, trace *h3SetupTrace, udpReady ...func(net.Addr)) (net.PacketConn, *quic.Conn, error) {
	quicEndpoint, ok := endpoint.(*net.UDPAddr)
	if !ok || quicEndpoint == nil {
		return nil, nil, errors.New("missing HTTP/3 UDP endpoint")
	}
	endpointAddrPort := quicEndpoint.AddrPort()
	// The remote endpoint is known. A connected UDP dial uses the same
	// destination-aware socket protection / network selection as other
	// Android dialed sockets, rather than an unconnected listener.
	rawConn, err := dialer.DialContext(ctx, N.NetworkUDP,
		M.SocksaddrFromNetIP(netip.AddrPortFrom(endpointAddrPort.Addr().Unmap(), endpointAddrPort.Port())))
	if err != nil {
		return nil, nil, fmt.Errorf("MASQUE H3 UDP socket: %w", err)
	}
	// Observe the actual socket before the QUIC handshake, including failures.
	// The local endpoint can be correlated with TUN ingress in Android logs.
	for _, observe := range udpReady {
		if observe != nil {
			observe(rawConn.LocalAddr())
		}
	}
	if connectIP {
		// Only enable the native dialer's opt-in reader, not a UDP socket
		// buried inside an opaque tunnel. Do not replace any tracking wrappers.
		reader, _ := N.UnwrapCountReader(rawConn, nil)
		batchEnabled := false
		if batch, ok := reader.(interface{ EnableMasqueBatchReads() bool }); ok {
			batchEnabled = batch.EnableMasqueBatchReads()
		}
		if trace != nil {
			trace.mu.Lock()
			trace.udpBatchEnabled = batchEnabled
			trace.mu.Unlock()
		}
	}
	var udpConn net.PacketConn = bufio.NewUnbindPacketConn(rawConn)
	if connectIP && trace != nil {
		udpConn = trace.observeUDP(udpConn)
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	var conn *quic.Conn
	if connectIP {
		stdConfig, configErr := tlsConfig.STDConfig()
		if configErr != nil {
			_ = udpConn.Close()
			return nil, nil, fmt.Errorf("MASQUE H3 TLS configuration: %w", configErr)
		}
		stdConfig = stdConfig.Clone()
		stdConfig.ClientSessionCache = nil
		stdConfig.SessionTicketsDisabled = true
		conn, err = quic.DialEarly(ctx, udpConn, quicEndpoint, stdConfig, quicConfig)
		if err == nil {
			select {
			case <-conn.HandshakeComplete():
				err = ctx.Err()
				if err == nil {
					err = conn.Context().Err()
				}
			case <-ctx.Done():
				err = ctx.Err()
			case <-conn.Context().Done():
				err = context.Cause(conn.Context())
			}
			if err == nil && !conn.ConnectionState().TLS.HandshakeComplete {
				err = errors.New("MASQUE TLS handshake not complete")
			}
			if err != nil {
				_ = conn.CloseWithError(0, "handshake failed")
			}
		}
	} else {
		conn, err = qtls.Dial(
			ctx,
			bufio.NewBindPacketConn(udpConn, quicEndpoint),
			NewTLSConfig(tlsConfig, 20),
			quicConfig,
		)
	}
	if err != nil {
		_ = udpConn.Close()
		return nil, nil, fmt.Errorf("MASQUE H3 QUIC handshake: %w", err)
	}
	if conn.ConnectionState().TLS.NegotiatedProtocol != http3.NextProtoH3 {
		_ = conn.CloseWithError(0, "invalid ALPN")
		_ = udpConn.Close()
		return nil, nil, errors.New("MASQUE HTTP/3 ALPN not negotiated")
	}
	if congestionControl != nil {
		conn.SetCongestionControl(congestionControl(conn))
	}
	return udpConn, conn, nil
}

// Reject truncated and inconsistent IP packets before they enter the stack or
// the CONNECT-IP codec. Jumbograms are outside the supported tunnel MTU.
func validateIPPacket(b []byte) error {
	if len(b) == 0 {
		return errors.New("connect-ip: empty IP packet")
	}
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return errors.New("connect-ip: short IPv4 packet")
		}
		h := int(b[0]&15) * 4
		if h < 20 || h > len(b) || int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
			return errors.New("connect-ip: invalid IPv4 length")
		}
	case 6:
		if len(b) < 40 || int(binary.BigEndian.Uint16(b[4:6]))+40 != len(b) {
			return errors.New("connect-ip: invalid IPv6 length")
		}
	default:
		return errors.New("connect-ip: invalid IP version")
	}
	return nil
}
