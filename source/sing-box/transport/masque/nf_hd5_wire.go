package masque

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// All bootstrap packets are IPv4 UDP. The old path is a private CONNECT-IP
// stream; no user packet or socket ever uses its temporary address.
func hd5Sum(b []byte, sum uint32) uint16 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) > 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&65535 + sum>>16
	}
	return ^uint16(sum)
}
func hd5Pseudo(b []byte) uint32 {
	return uint32(^hd5Sum(b[12:20], 0)) + 17 + uint32(len(b)-20)
}
func hd5Packet(src, dst netip.AddrPort, data []byte) []byte {
	p := make([]byte, 28+len(data))
	put := binary.BigEndian.PutUint16
	p[0], p[8], p[9] = 0x45, 64, 17
	put(p[2:], uint16(len(p)))
	copy(p[12:16], src.Addr().AsSlice())
	copy(p[16:20], dst.Addr().AsSlice())
	put(p[10:], ipv4HeaderChecksum(p[:20]))
	put(p[20:], src.Port())
	put(p[22:], dst.Port())
	put(p[24:], uint16(len(p)-20))
	copy(p[28:], data)
	sum := hd5Sum(p[20:], hd5Pseudo(p))
	if sum == 0 {
		sum = 65535
	}
	put(p[26:], sum)
	return p
}
func hd5Payload(p []byte, src, dst netip.AddrPort) []byte {
	u := binary.BigEndian.Uint16
	if len(p) < 29 || len(p) > 65535 || p[0] != 0x45 || p[9] != 17 || p[8] == 0 || u(p[6:])&0xbfff != 0 || int(u(p[2:])) != len(p) || int(u(p[24:])) != len(p)-20 || hd5Sum(p[:20], 0) != 0 {
		return nil
	}
	if u(p[20:]) != src.Port() || u(p[22:]) != dst.Port() || netip.AddrFrom4([4]byte(p[12:16])) != src.Addr() || netip.AddrFrom4([4]byte(p[16:20])) != dst.Addr() {
		return nil
	}
	if u(p[26:]) != 0 && hd5Sum(p[20:], hd5Pseudo(p)) != 0 {
		return nil
	}
	return p[28:]
}
func hd5Port() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return 49152 + binary.BigEndian.Uint16(b[:])%16384
}

type hd5Counts struct{ tx, rx, largest atomic.Uint64 }

func (c *hd5Counts) received(n int) {
	c.rx.Add(1)
	for {
		old := c.largest.Load()
		if old >= uint64(n) || c.largest.CompareAndSwap(old, uint64(n)) {
			break
		}
	}
}

// quic-go keeps the first Transport registered with the connection after
// Switch. Retire its stream without returning a fatal socket error to QUIC.
type hd5Carrier struct {
	src, dst netip.AddrPort
	stream   IpConn
	stats    *hd5Counts
	muted    atomic.Bool
	forward  atomic.Pointer[hd5Direct]
	done     chan struct{}
	wake     sync.Once
	release  func(verified bool) error
}

func (c *hd5Carrier) LocalAddr() net.Addr { return net.UDPAddrFromAddrPort(c.src) }
func (c *hd5Carrier) WriteTo(b []byte, a net.Addr) (int, error) {
	dst, ok := a.(*net.UDPAddr)
	if !ok || dst.AddrPort().Addr().Unmap() != c.dst.Addr() || dst.Port != int(c.dst.Port()) {
		return 0, errors.New("HD5 destination")
	}
	if c.muted.Load() {
		// Muting also happens during teardown. Only a successful Switch
		// authorizes forwarding a queued write, never a failed AddPath.
		select {
		case <-c.done:
			return 0, net.ErrClosed
		default:
		}
		if next := c.forward.Load(); next != nil {
			return next.write(b, a)
		}
		return 0, net.ErrClosed
	}
	if len(b) > connectIPMTU-28 {
		// The private carrier cannot fragment PMTU probes. Model an MTU
		// black hole for the probe only; QUIC resets discovery on migration.
		// Never count this as a sent datagram or a path confirmation.
		return len(b), nil
	}
	icmp, err := c.stream.WritePacket(hd5Packet(c.src, c.dst, b))
	if err != nil {
		return 0, err
	}
	if len(icmp) > 0 {
		return 0, io.ErrShortWrite
	}
	c.stats.tx.Add(1)
	return len(b), nil
}
func (c *hd5Carrier) ReadFrom(b []byte) (int, net.Addr, error) {
	for !c.muted.Load() {
		p, err := c.stream.ReadPacket()
		if c.muted.Load() {
			break
		}
		if err != nil {
			return 0, nil, err
		}
		data := hd5Payload(p, c.dst, c.src)
		if len(data) == 0 || len(data) > len(b) {
			continue
		}
		c.stats.received(len(data))
		return copy(b, data), net.UDPAddrFromAddrPort(c.dst), nil
	}
	<-c.done
	return 0, nil, net.ErrClosed
}
func (c *hd5Carrier) Close() error {
	c.muted.Store(true)
	c.wake.Do(func() { close(c.done) })
	return c.release(false)
}
func (c *hd5Carrier) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *hd5Carrier) SetReadDeadline(t time.Time) error {
	// The only caller is Transport.Close, which requests immediate wakeup.
	if !t.IsZero() {
		if t.After(time.Now()) {
			return os.ErrInvalid
		}
		return c.Close()
	}
	return nil
}
func (*hd5Carrier) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

type hd5Direct struct {
	net.PacketConn
	stats    *hd5Counts
	peer     netip.AddrPort
	pending  atomic.Bool
	txWaiter atomic.Pointer[chan struct{}]
	switched chan struct{}
}

func (c *hd5Direct) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.write(p, addr)
	if err == nil && n == len(p) && c.pending.CompareAndSwap(true, false) {
		close(c.switched)
	}
	return n, err
}
func (c *hd5Direct) write(p []byte, addr net.Addr) (int, error) {
	a, ok := addr.(*net.UDPAddr)
	if !ok || a.AddrPort().Addr().Unmap() != c.peer.Addr() || a.Port != int(c.peer.Port()) {
		return 0, errors.New("HD5 destination")
	}
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil && n == len(p) {
		c.stats.tx.Add(1)
		if w := c.txWaiter.Load(); w != nil && c.txWaiter.CompareAndSwap(w, nil) {
			close(*w)
		}
	}
	return n, err
}

// The read goroutine can deliver a correlated answer before the UDP write
// returns to the sender. Wait for an actual successful completion under
// the original proof deadline. There is exactly one setup reader.
func (c *hd5Direct) sentSince(ctx context.Context, tx uint64) bool {
	if c.stats.tx.Load() > tx {
		return true
	}
	done := make(chan struct{})
	c.txWaiter.Store(&done)
	defer c.txWaiter.CompareAndSwap(&done, nil)
	if c.stats.tx.Load() > tx {
		return true
	} // covers a write racing registration
	select {
	case <-ctx.Done():
		return false
	case <-done:
		return c.stats.tx.Load() > tx
	}
}

func (c *hd5Direct) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		c.stats.received(n)
	}
	return n, addr, err
}

// A fresh question is created only after the carrier is muted. Negative
// resolution of a random .invalid name is a valid DNS exchange. No OS DNS.
var hd5Resolver = netip.MustParseAddrPort("1.1.1.1:53")

type hd5Question struct {
	src    netip.AddrPort
	q      *dns.Msg
	packet []byte
}

func hd5Query(local netip.Addr, padded bool) (hd5Question, error) {
	var token [18]byte
	rand.Read(token[:])
	q := new(dns.Msg).SetQuestion(hex.EncodeToString(token[2:])+".invalid.", dns.TypeA)
	q.Id = binary.BigEndian.Uint16(token[:])
	q.SetEdns0(1232, false)
	if padded {
		q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_PADDING{Padding: make([]byte, 992)})
	}
	wire, err := q.Pack()
	if err != nil {
		return hd5Question{}, err
	}
	src := netip.AddrPortFrom(local, hd5Port())
	return hd5Question{src, q, hd5Packet(src, hd5Resolver, wire)}, nil
}
func (q hd5Question) accepts(p []byte) bool {
	data := hd5Payload(p, hd5Resolver, q.src)
	if len(data) < 12 {
		return false
	}
	var r dns.Msg
	return r.Unpack(data) == nil && r.Response && !r.Truncated && r.Opcode == dns.OpcodeQuery && r.Id == q.q.Id && len(r.Question) == 1 && r.Question[0] == q.q.Question[0] && (r.Rcode == dns.RcodeSuccess || r.Rcode == dns.RcodeNameError)
}
