//go:build nf_hd3_lab

// Standalone JNI lab. Only linked into the disposable Android test APK.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"github.com/sagernet/sing-box/common/hdvpn"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	wg "github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

type stages struct {
	logger.ContextLogger
	event func(string)
}

func (s stages) Info(args ...any) {
	if len(args) < 2 || args[0] != "HD3 stage=" {
		return
	}
	if stage, ok := args[1].(string); ok {
		switch stage {
		case "WG_HANDSHAKE", "WG_AUTHENTICATED", "DIRECT_PROBE", "SESSION_CONFIRMED", "HELPER_SOCKET_RELEASED", "DIRECT_ACTIVE", "FAILED", "TIMEOUT", "NETWORK_CHANGED":
			s.event(stage)
		}
	}
}

type inputs struct {
	Drop, H2    bool
	Port, Peer  uint16
	Pin         []byte
	Key, Public string
}

func run(data []byte, p hdvpn.Platform, event func(string)) bool {
	var cases []inputs
	if json.Unmarshal(data, &cases) != nil || len(cases) != 3 || !cases[2].Drop || cases[0].Drop || cases[1].Drop || !cases[0].H2 || cases[1].H2 {
		return false
	}
	for _, c := range cases {
		if c.H2 {
			event("H2")
		} else {
			event("H3")
		}
		if !trial(c, p, event) {
			return false
		}
	}
	return true
}
func trial(in inputs, p hdvpn.Platform, event func(string)) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	gw := netip.MustParseAddr("10.0.2.2")
	outer := netip.AddrPortFrom(gw, in.Port)
	peer := netip.AddrPortFrom(gw, in.Peer)
	ctx = hdvpn.With(ctx, p, "temporary", outer, peer, in.H2)
	sockets := hdvpn.Get(ctx, "temporary")
	pub, err := x509.ParsePKIXPublicKey(in.Pin)
	if err != nil {
		return false
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false
	}
	cert, err := masque.GenerateCert(key, &key.PublicKey)
	if err != nil {
		return false
	}
	server, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return false
	}
	tls, err := boxTLS.NewMASQUEClient(ctx, nil, "localhost", cert, key, server, option.MASQUEOutboundTLSOptions{})
	if err != nil {
		return false
	}
	var dst net.Addr = net.UDPAddrFromAddrPort(outer)
	if in.H2 {
		// Use the same IPv4-mapped representation as the MASQUE outbound.
		dst = &net.TCPAddr{IP: net.ParseIP(gw.String()), Port: int(in.Port)}
	}
	logger := stages{log.NewNOPFactory().Logger(), event}
	event("helper")
	m, err := masque.NewManagedClient(ctx, logger, masque.TunnelOptions{
		UseHTTP2: in.H2, Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
		TLSConfig: tls, Dialer: sockets, Endpoint: dst, HandshakeTimeout: 6 * time.Second,
	}, time.Second, time.Second, 0)
	if err != nil {
		return false
	}
	defer m.Close()
	dnsAddr := netip.MustParseAddr("10.80.0.2")
	o := wg.EndpointOptions{Context: ctx, Logger: logger, Workers: 1, Dialer: sockets, PrivateKey: in.Key,
		Address:           []netip.Prefix{netip.MustParsePrefix("10.80.0.1/32")},
		Peers:             []wg.PeerOptions{{Endpoint: M.SocksaddrFromNetIP(peer), PublicKey: in.Public, AllowedIPs: []netip.Prefix{netip.PrefixFrom(dnsAddr, 32)}}},
		NFHandshakeDetour: &wg.HandshakeDetour{Helper: m.ListenPacket, ProbeDNS: dnsAddr, Timeout: 15 * time.Second},
	}
	if in.Drop {
		o.NFHandshakeDetour.Timeout = 5 * time.Second
		event("no_udp_return")
	}
	event("endpoint")
	e, err := wg.NewEndpoint(o)
	if err != nil {
		return false
	}
	defer e.Close()
	event("transition")
	err = e.StartDetour(ctx)
	if in.Drop {
		if err == nil || e.TransportReady() || m.Usage().UDP != 0 {
			return false
		}
		if _, err = e.DialContext(ctx, "udp", M.SocksaddrFrom(dnsAddr, 53)); err == nil {
			return false
		}
		event("direct_refused")
		return true
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			event("deadline")
		}
		return false
	}
	if !e.TransportReady() || m.Usage().UDP != 0 {
		return false
	}
	event("socket_released")
	deadline := time.Now().Add(6 * time.Second)
	for m.Usage().Built && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}
	if m.Usage().Built {
		return false
	}
	event("S49_teardown")
	udp, err := e.DialContext(ctx, "udp", M.SocksaddrFrom(dnsAddr, 53))
	if err != nil {
		return false
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(4 * time.Second))
	q := new(dns.Msg).SetQuestion("hd3.invalid.", dns.TypeA)
	wire, _ := q.Pack()
	if _, err = udp.Write(wire); err != nil {
		return false
	}
	var b [1500]byte
	n, err := udp.Read(b[:])
	var r dns.Msg
	if err != nil || r.Unpack(b[:n]) != nil || r.Id != q.Id || !r.Response || r.Rcode != dns.RcodeNameError {
		return false
	}
	event("DNS")
	tcp, err := e.DialContext(ctx, "tcp", M.SocksaddrFrom(dnsAddr, 18888))
	if err != nil {
		return false
	}
	defer tcp.Close()
	tcp.SetDeadline(time.Now().Add(4 * time.Second))
	body := bytes.Repeat([]byte{75}, 1024)
	if _, err = tcp.Write(body); err != nil {
		return false
	}
	if _, err = io.ReadFull(tcp, b[:1024]); err != nil || !bytes.Equal(body, b[:1024]) {
		return false
	}
	event("TCP")
	if e.Lookup(dnsAddr).NFSessionGeneration() != 1 {
		return false
	}
	event("generation_one")
	if e.BindUpdate() == nil || e.TransportReady() {
		return false
	}
	if _, err = e.DialContext(ctx, "udp", M.SocksaddrFrom(dnsAddr, 53)); err == nil {
		return false
	}
	event("reset_stopped")
	return true
}
func main() {}
