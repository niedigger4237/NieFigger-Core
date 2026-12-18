package wireguard

import (
	"encoding/binary"
	"fmt"
	"errors"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/wireguard-go/conn"
)

const TransportProtonUDPByeDPI = "proton_udp_byedpi"

func validateByeDPI(o EndpointOptions) error {
	if runtime.GOOS != "linux" && !byeDPIAndroidProbe {
		return errors.New("byedpi: Android requires the s13 test build, otherwise Linux only")
	}
	if o.ByeDPI == nil || o.ByeDPI.Adaptive || (o.ByeDPI.Strategy != "baseline" && o.ByeDPI.Strategy != "fake_once") {
		return errors.New("byedpi: select baseline or fake_once without adaptive mode")
	}
	if len(o.Peers) != 1 || o.ListenPort != 0 || o.Amnezia != nil || o.NFAWGAdaptiveRecovery || o.NFHasDetour {
		return errors.New("byedpi: requires one direct peer without AWG or listen port")
	}
	p := o.Peers[0]
	if !p.Endpoint.Addr.IsValid() || p.Endpoint.Addr.IsUnspecified() || p.Endpoint.Addr.IsMulticast() || p.Endpoint.Addr.Zone() != "" || p.Endpoint.Port == 0 || len(p.Reserved) != 0 {
		return errors.New("byedpi: explicit unicast IP and port required without reserved bytes")
	}
	return nil
}

// One socket generation owns one optional prelude. Keep ordinary data off the
// lock and never change the socket-wide TTL, even temporarily.
type ProtonUDPByeDPIBind struct {
	conn.Bind
	mu          sync.Mutex
	v4, v6      syscall.RawConn
	fake, armed bool
	opened bool
	diagnostic func(string)
	generation atomic.Pointer[byeDPIGeneration]
}

// Observations are bounded per successful Open, not per data packet.
// Packet types are not proof of an authenticated WireGuard response.
type byeDPIGeneration struct {
	txOK, txFailed, rx, response atomic.Bool
}

func (b *ProtonUDPByeDPIBind) report(message string) {
	if b.diagnostic != nil {
		b.diagnostic("S13 " + message)
	}
}

func newByeDPIBind(base control.Func, strategy string) *ProtonUDPByeDPIBind {
	b := &ProtonUDPByeDPIBind{fake: strategy == "fake_once"}
	b.Bind = conn.NewDefaultBind(control.Append(base, func(network, address string, raw syscall.RawConn) error {
		if network == "udp4" {
			b.v4 = raw
		} else if network == "udp6" {
			b.v6 = raw
		}
		return nil
	}))
	return b
}

func (b *ProtonUDPByeDPIBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	b.v4, b.v6 = nil, nil
	f, p, e := b.Bind.Open(port)
	if e != nil {
		b.v4, b.v6 = nil, nil
		b.report("UDP open/control failed")
		return nil, 0, e
	}
	b.opened, b.armed = true, b.fake
	if b.diagnostic != nil {
		g := new(byeDPIGeneration)
		b.generation.Store(g)
		b.report(fmt.Sprintf("UDP sockets opened; controls completed v4=%t v6=%t", b.v4 != nil, b.v6 != nil))
		for i, receive := range f {
			f[i] = b.observeReceive(receive, g)
		}
	}
	return f, p, nil
}

func (b *ProtonUDPByeDPIBind) observeReceive(receive conn.ReceiveFunc, g *byeDPIGeneration) conn.ReceiveFunc {
	return func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := receive(packets, sizes, eps)
		if err == nil {
			for i := 0; i < n; i++ {
				if sizes[i] <= 0 {
					continue
				}
				if g.rx.CompareAndSwap(false, true) {
					b.report("first UDP datagram received")
				}
				if sizes[i] == 92 && len(packets[i]) >= 4 && binary.LittleEndian.Uint32(packets[i]) == 2 &&
					g.response.CompareAndSwap(false, true) {
					b.report("handshake response datagram received; authentication pending")
				}
			}
		}
		return n, err
	}
}

func (b *ProtonUDPByeDPIBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	wasOpen := b.opened
	b.opened, b.armed = false, false
	b.generation.Store(nil)
	b.v4, b.v6 = nil, nil
	err := b.Bind.Close()
	if wasOpen {
		b.report("UDP sockets closed")
	}
	return err
}

func (b *ProtonUDPByeDPIBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	initiation := len(bufs) > 0 && offset >= 0 && len(bufs[0])-offset == 148 && binary.LittleEndian.Uint32(bufs[0][offset:]) == 1
	g := b.generation.Load()
	if b.fake && initiation {
		b.mu.Lock()
		if b.armed {
			dst, err := netip.ParseAddrPort(ep.DstToString())
			if err != nil {
				b.mu.Unlock()
				b.report("prelude endpoint invalid")
				return err
			}
			raw := b.v4
			if dst.Addr().Is6() {
				raw = b.v6
			}
			if raw == nil {
				b.mu.Unlock()
				b.report("prelude native socket missing")
				return errors.New("byedpi: no native socket")
			}
			if err = sendByeDPIPrelude(raw, dst); err != nil {
				b.mu.Unlock()
				b.report("prelude send failed; initiation not sent")
				return err
			}
			b.armed = false
			b.report("fake_once prelude sent")
		}
		// Keep prelude and its first initiation ordered against other initiations.
		defer b.mu.Unlock()
	}
	err := b.Bind.Send(bufs, ep, offset)
	if initiation && g != nil {
		if err == nil && g.txOK.CompareAndSwap(false, true) {
			b.report("handshake initiation sent")
		} else if err != nil && g.txFailed.CompareAndSwap(false, true) {
			b.report("handshake initiation send failed")
		}
	}
	return err
}
