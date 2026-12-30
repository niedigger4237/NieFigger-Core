package wireguard

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

// One Open generation, two fixed path identities. Neither the destination nor
// the socket is ever chosen by an incoming source address. Never reopen on
// failure: a replacement needs a new authenticated transition.
type detourBind struct {
	retire                     sync.Once
	peer                       netip.AddrPort
	mu                         sync.Mutex
	opened, stopped, committed bool
	helper, direct             net.PacketConn
	directReady                chan struct{}
	done                       chan struct{}
	helperWriters              sync.WaitGroup
	fail                       func()
}

func newDetourBind(peer netip.AddrPort, helper net.PacketConn, fail func()) *detourBind {
	return &detourBind{peer: peer, helper: helper, fail: fail, directReady: make(chan struct{}), done: make(chan struct{})}
}

func (b *detourBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if port != 0 || b.opened || b.stopped {
		return nil, 0, net.ErrClosed
	}
	b.opened = true
	return []conn.ReceiveFunc{b.receive(false), b.receive(true)}, 0, nil
}

func (b *detourBind) selectDirect(c net.PacketConn) error {
	b.mu.Lock()
	if b.stopped || !b.opened || b.direct != nil {
		b.mu.Unlock()
		c.Close()
		return net.ErrClosed
	}
	b.direct = c
	close(b.directReady)
	b.mu.Unlock()
	// No new helper writer can enter. Cancellation closes both sockets.
	b.helperWriters.Wait()
	return nil
}

func (b *detourBind) receive(direct bool) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		if direct {
			select {
			case <-b.directReady:
			case <-b.done:
				return 0, net.ErrClosed
			}
		}
		b.mu.Lock()
		c := b.helper
		if direct {
			c = b.direct
		}
		b.mu.Unlock()
		for c != nil {
			n, addr, err := c.ReadFrom(packets[0])
			b.mu.Lock()
			live := !b.stopped && direct == (b.direct != nil)
			b.mu.Unlock()
			if !live {
				return 0, net.ErrClosed
			}
			if err != nil {
				b.fail()
				return 0, net.ErrClosed
			}
			if M.SocksaddrFromNet(addr).Unwrap().AddrPort() != b.peer {
				continue
			}
			eps[0] = remoteEndpoint(b.peer)
			sizes[0] = n
			return 1, nil
		}
		return 0, net.ErrClosed
	}
}

func (b *detourBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	if ep != remoteEndpoint(b.peer) {
		return errors.New("handshake detour: unexpected destination")
	}
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return net.ErrClosed
	}
	c := b.direct
	checking := c != nil && !b.committed
	if c == nil {
		c = b.helper
		b.helperWriters.Add(1)
		defer b.helperWriters.Done()
	}
	b.mu.Unlock()
	dst := net.UDPAddrFromAddrPort(b.peer)
	for _, buf := range bufs {
		data := buf[offset:]
		// A fresh initiation/response would be recovery, never continuity.
		if checking && (len(data) < 4 || data[0] != byte(device.MessageTransportType)) {
			b.fail()
			return errors.New("handshake detour: session changed during confirmation")
		}
		n, err := c.WriteTo(data, dst)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			b.fail()
			return err
		}
	}
	return nil
}

func (b *detourBind) releaseHelper() error {
	b.mu.Lock()
	c := b.helper
	b.helper = nil
	b.mu.Unlock()
	if c == nil {
		return net.ErrClosed
	}
	return c.Close()
}

func (b *detourBind) Close() error {
	// WireGuard calls Close before the very first Open.
	b.mu.Lock()
	opened := b.opened
	b.mu.Unlock()
	if opened {
		b.shutdown()
	}
	return nil
}

func (b *detourBind) shutdown() {
	b.retire.Do(func() {
		b.mu.Lock()
		b.stopped = true
		close(b.done)
		h, d := b.helper, b.direct
		b.helper, b.direct = nil, nil
		b.mu.Unlock()
		if d != nil {
			d.Close()
		}
		if h != nil {
			h.Close()
		}
	})
}

func (*detourBind) BatchSize() int { return 1 }
func (*detourBind) SetMark(mark uint32) error {
	if mark != 0 {
		return errors.New("handshake detour: unsupported mark")
	}
	return nil
}
func (b *detourBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	if err != nil || a != b.peer {
		return nil, errors.New("handshake detour: expected fixed UDP peer")
	}
	return remoteEndpoint(a), nil
}
