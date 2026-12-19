//go:build with_gvisor

package wireguard

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

// Independent server-side decoder. It implements the reference framing
// rather than calling the client codec, so mutually matching codec bugs
// cannot make this integration test pass.
type protonReferenceRX struct {
	prefix [8]byte
	next uint64
	have bool
}

func (r *protonReferenceRX) read(c io.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(c, h[:]); err != nil { return nil, err }
	kind, size := h[0]>>6, int(h[0]&63)*256+int(h[1])
	if size == 0 { return nil, errors.New("empty frame") }
	var p []byte
	switch kind {
	case 0:
		p = make([]byte, size)
		if _, err := io.ReadFull(c, p); err != nil { return nil, err }
		if len(p) >= 16 && binary.LittleEndian.Uint32(p[:4]) == 4 {
			copy(r.prefix[:], p[:8])
			r.next = binary.LittleEndian.Uint64(p[8:16])
			r.have = true
		}
	case 2:
		if !r.have { return nil, errors.New("missing data prefix") }
		p = make([]byte, size+16)
		copy(p[:8], r.prefix[:])
		binary.LittleEndian.PutUint64(p[8:16], r.next)
		if _, err := io.ReadFull(c, p[16:]); err != nil { return nil, err }
	default:
		return nil, errors.New("invalid frame kind")
	}
	r.next++
	return p, nil
}

// Send complete frames or compressed consecutive data packets independently
// of the production writer. One TCP connection, one native UDP server.
type protonReferenceTX struct {
	prefix [8]byte
	last uint64
	have bool
}

func (w *protonReferenceTX) write(c net.Conn, p []byte) error {
	kind := byte(0)
	payload := p
	if len(p) >= 32 && binary.LittleEndian.Uint32(p[:4]) == 4 {
		n := binary.LittleEndian.Uint64(p[8:16])
		if w.have && bytes.Equal(w.prefix[:], p[:8]) && n == w.last+1 {
			kind, payload = 2, p[16:]
		}
		copy(w.prefix[:], p[:8])
		w.last, w.have = n, true
	} else { w.have = false }
	frame := make([]byte, 2+len(payload))
	frame[0] = kind<<6 | byte(len(payload)>>8)
	frame[1] = byte(len(payload))
	copy(frame[2:], payload)
	n, err := c.Write(frame)
	if err == nil && n != len(frame) { return io.ErrShortWrite }
	return err
}

func protonTestBridge(t *testing.T, listener net.Listener, udp *net.UDPConn, server *net.UDPAddr) {
	t.Helper()
	done := make(chan struct{})
	var guard sync.Mutex
	var active net.Conn
	stopping := false
	t.Cleanup(func() {
		guard.Lock()
		stopping = true
		if active != nil { _ = active.Close() }
		guard.Unlock()
		_ = listener.Close()
		_ = udp.Close()
		select {
		case <-done:
		case <-time.After(3*time.Second): t.Error("reference bridge did not stop")
		}
	})
	go func() {
		defer close(done)
		c, err := listener.Accept()
		if err != nil { return }
		guard.Lock()
		if stopping { guard.Unlock(); _ = c.Close(); return }
		active = c
		guard.Unlock()
		defer c.Close()
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			defer c.Close()
			var tx protonReferenceTX
			p := make([]byte, 65535)
			for {
				n, addr, err := udp.ReadFromUDP(p)
				if err != nil { return }
				if !addr.IP.Equal(server.IP) || addr.Port != server.Port { continue }
				if err := tx.write(c, p[:n]); err != nil { return }
			}
		}()
		var rx protonReferenceRX
		for {
			p, err := rx.read(c)
			if err != nil { break }
			if _, err = udp.WriteToUDP(p, server); err != nil { break }
		}
		_ = c.Close()
		_ = udp.Close()
		<-writerDone
	}()
}

func TestNFProtonTCPByeDPIEncryptedTunnel(t *testing.T) {
 protonTestEncryptedTunnel(t, TransportProtonTCPByeDPI, "", false, nil)
}

func TestNFProtonTCPEncryptedTunnel(t *testing.T) {
 protonTestEncryptedTunnel(t, TransportProtonTCP, "", false, nil)
}

func TestNFProtonTCPAdaptiveEncryptedTunnel(t *testing.T) {
	protonTestEncryptedTunnel(t, TransportProtonTCPByeDPI, "", false, nil, "adaptive")
}

func TestNFProtonTCPMultiSplitEncryptedTunnel(t *testing.T) {
	protonTestEncryptedTunnel(t, TransportProtonTCPByeDPI, "", false, nil, "split_multi")
}

func protonTestEncryptedTunnel(t *testing.T, transport, serverName string, recordFragment bool, wrap func(net.Listener) net.Listener, strategies ...string) {
	strategy := ""
	if len(strategies) != 0 { strategy = strategies[0] }
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	aKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	bKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil { t.Fatal(err) }
	aAddresses := []netip.Prefix{netip.MustParsePrefix("10.79.0.1/24"), netip.MustParsePrefix("fd79::1/64")}
	bAddresses := []netip.Prefix{netip.MustParsePrefix("10.79.0.2/24"), netip.MustParsePrefix("fd79::2/64")}
	aAllowed := []netip.Prefix{netip.MustParsePrefix("10.79.0.1/32"), netip.MustParsePrefix("fd79::1/128")}
	bAllowed := []netip.Prefix{netip.MustParsePrefix("10.79.0.2/32"), netip.MustParsePrefix("fd79::2/128")}
	logger := log.NewNOPFactory().Logger()
	outerTCP, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = outerTCP.Close() })
	outerUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = outerUDP.Close() })
	serverStack, err := newStackDevice(DeviceOptions{Context: ctx, Logger: logger, MTU: 1420, Address: bAddresses, AllowedAddress: aAllowed})
	if err != nil { t.Fatal(err) }
	server := device.NewDevice(ctx, serverStack, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelSilent, ""), 2, 0, true)
	t.Cleanup(server.Close)
	config := fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\nallowed_ip=%s\n",
		hex.EncodeToString(bKey.Bytes()), hex.EncodeToString(aKey.PublicKey().Bytes()), outerUDP.LocalAddr(), aAllowed[0], aAllowed[1])
	if err := server.IpcSet(config); err != nil { t.Fatal("server IPC failed", err) }
	if err := serverStack.Start(); err != nil { t.Fatal(err) }
	if err := server.Up(); err != nil { t.Fatal(err) }
	dump, err := server.IpcGet()
	if err != nil { t.Fatal("server IPC read failed") }
	var port int
	for _, line := range strings.Split(dump, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok { port, _ = strconv.Atoi(value) }
	}
	if port == 0 { t.Fatal("server has no UDP port") }
	var listener net.Listener = outerTCP
 if wrap != nil { listener = wrap(listener) }
 protonTestBridge(t, listener, outerUDP, &net.UDPAddr{IP: net.IPv4(127,0,0,1), Port: port})
	d := &protonTestDialer{dial: func(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
		if network != "tcp" { return nil, errors.New("non-TCP outer dial") }
		return (&net.Dialer{}).DialContext(ctx, network, dest.String())
	}}
	client, err := NewEndpoint(EndpointOptions{
		Context: ctx, Logger: logger, Transport: transport, ProtonTCPByeDPIStrategy: strategy, ProtonStealthServerName: serverName, ProtonStealthRecordFragment: recordFragment, Dialer: d,
		Address: aAddresses, MTU: 1420, Workers: 2, DisablePauses: true,
		PrivateKey: base64.StdEncoding.EncodeToString(aKey.Bytes()),
		Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr(outerTCP.Addr().String()),
			PublicKey: base64.StdEncoding.EncodeToString(bKey.PublicKey().Bytes()), AllowedIPs: bAllowed}},
	})
	if err != nil { t.Fatal(err) }
	t.Cleanup(func(){ _ = client.Close() })
	if err := client.Start(false); err != nil { t.Fatal(err) }
	if err := client.device.Up(); err != nil { t.Fatal(err) }
	for _, addr := range []netip.Addr{bAddresses[0].Addr(), bAddresses[1].Addr()} {
		t.Run(addr.String(), func(t *testing.T) {
			proto := header.IPv4ProtocolNumber
			if addr.Is6() { proto = header.IPv6ProtocolNumber }
			full := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(addr), Port: 18765}
			listener, err := gonet.ListenTCP(serverStack.stack, full, proto)
			if err != nil { t.Fatal(err) }
			defer listener.Close()
			payload := bytes.Repeat([]byte("encrypted tcp "), 300)
			echoDone := make(chan error, 1)
			go func() {
				c, err := listener.Accept()
				if err != nil { echoDone <- err; return }
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(8*time.Second))
				p := make([]byte, len(payload))
				if _, err = io.ReadFull(c, p); err == nil {
					_, err = io.Copy(c, bytes.NewReader(p))
				}
				echoDone <- err
			}()
			tcp, err := client.DialContext(ctx, "tcp", M.SocksaddrFromNetIP(netip.AddrPortFrom(addr, full.Port)))
			if err != nil { t.Fatal(err) }
			defer tcp.Close()
			_ = tcp.SetDeadline(time.Now().Add(8*time.Second))
			if _, err := io.Copy(tcp, bytes.NewReader(payload)); err != nil { t.Fatal(err) }
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(tcp, got); err != nil || !bytes.Equal(got, payload) { t.Fatalf("TCP echo: %v", err) }
			if err := <-echoDone; err != nil { t.Fatal(err) }

			full.Port++
			udp, err := gonet.DialUDP(serverStack.stack, &full, nil, proto)
			if err != nil { t.Fatal(err) }
			defer udp.Close()
			_ = udp.SetDeadline(time.Now().Add(8*time.Second))
			remote := M.SocksaddrFromNetIP(netip.AddrPortFrom(addr, full.Port))
			packets, err := client.ListenPacket(ctx, remote)
			if err != nil { t.Fatal(err) }
			defer packets.Close()
			_ = packets.SetDeadline(time.Now().Add(8*time.Second))
			for _, size := range []int{1, 32, 1280} {
				want := bytes.Repeat([]byte{byte(size)}, size)
				if _, err := packets.WriteTo(want, remote.UDPAddr()); err != nil { t.Fatal(err) }
				buf := make([]byte, 2048)
				n, from, err := udp.ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], want) { t.Fatalf("UDP request: %v", err) }
				if _, err := udp.WriteTo(buf[:n], from); err != nil { t.Fatal(err) }
				n, _, err = packets.ReadFrom(buf)
				if err != nil || !bytes.Equal(buf[:n], want) { t.Fatalf("UDP reply: %v", err) }
			}
		})
	}
	if d.calls.Load() != 1 { t.Fatalf("unexpected outer TCP connections: %d", d.calls.Load()) }
	// Successful plaintext echo is evidence of actual Noise authentication
	// and encryption/decryption, not simply an open TCP connection.
}
