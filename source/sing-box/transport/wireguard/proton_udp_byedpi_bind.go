package wireguard

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/wireguard-go/conn"
)

const TransportProtonUDPByeDPI = "proton_udp_byedpi"

func validateByeDPI(o EndpointOptions) error {
	if runtime.GOOS != "linux" && !byeDPIAndroidProbe {
		return errors.New("byedpi: Android requires the s13 test build, otherwise Linux only")
	}
	if o.ByeDPI == nil {
		return errors.New("byedpi: missing options")
	}
	if err := s13ValidateHybrid(*o.ByeDPI); err != nil {
		return err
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
	*conn.StdNetBind
	mu          sync.Mutex
	armed bool
	hybrid s13HybridState
	opened bool
	diagnostic func(string)
	generation atomic.Pointer[byeDPIGeneration]
}

// Observations are bounded per successful Open, not per data packet.
// Packet types are not proof of an authenticated WireGuard response.
type byeDPIGeneration struct {
	txOK, txFailed, rx, response atomic.Bool
	// Sender/receiver index matching prevents stale retries from being cached.
	sender atomic.Uint64
	matched atomic.Bool
}

func (b *ProtonUDPByeDPIBind) report(message string) {
	if b.diagnostic != nil {
		b.diagnostic("S13 " + message)
	}
}

// Linux and Android DefaultBind use exactly NewStdNetBind. Embed the concrete
// native bind, not the minimal conn.Bind interface: optional fd, egress and
// activity methods must remain visible. The socket control is passed unchanged.
func newByeDPIBind(base control.Func, strategy string) *ProtonUDPByeDPIBind {
	return &ProtonUDPByeDPIBind{
		StdNetBind: conn.NewStdNetBind(base).(*conn.StdNetBind),
		hybrid: s13HybridState{options: option.ProtonUDPByeDPIOptions{Strategy: strategy}},
	}
}

var _ conn.Bind = (*ProtonUDPByeDPIBind)(nil)
var _ conn.PeekLookAtSocketFd = (*ProtonUDPByeDPIBind)(nil)

func (b *ProtonUDPByeDPIBind) NativeRouteBind() *conn.StdNetBind {
	return b.StdNetBind
}

func (b *ProtonUDPByeDPIBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.opened {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	f, p, e := b.StdNetBind.Open(port)
	if e != nil {
		b.report("UDP open/control failed")
		return nil, 0, e
	}
	b.opened, b.armed = true, true
	if b.diagnostic != nil || b.hybrid.options.Adaptive {
		g := new(byeDPIGeneration)
		b.generation.Store(g)
		b.report(fmt.Sprintf("UDP sockets opened; controls completed receivers=%d", len(f)))
		b.reportSocketState()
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
				if sizes[i] == 92 && len(packets[i]) >= 12 && binary.LittleEndian.Uint32(packets[i]) == 2 {
					if g.sender.Load() == uint64(binary.LittleEndian.Uint32(packets[i][8:12]))+1 {
						g.matched.Store(true)
					}
					if g.response.CompareAndSwap(false, true) {
						b.report("handshake response datagram received; authentication pending")
					}
				}
			}
		}
		return n, err
	}
}

// Keep native mark semantics, including errors. Observe only after an explicit
// mark request; do not set or clear a mark on our own.
func (b *ProtonUDPByeDPIBind) SetMark(mark uint32) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	err := b.StdNetBind.SetMark(mark)
	if err == nil && b.opened && b.diagnostic != nil {
		b.reportSocketState()
	}
	return err
}

func (b *ProtonUDPByeDPIBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	wasOpen := b.opened
	b.opened, b.armed = false, false
	b.generation.Store(nil)
	err := b.StdNetBind.Close()
	if wasOpen {
		b.report("UDP sockets closed")
	}
	return err
}

func (b *ProtonUDPByeDPIBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	initiation := len(bufs) > 0 && offset >= 0 && len(bufs[0])-offset == 148 && binary.LittleEndian.Uint32(bufs[0][offset:]) == 1
	g := b.generation.Load()
	if initiation && (b.hybrid.options.Strategy != "baseline") {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.opened {
			if err := b.hybridPrelude(ep); err != nil {
				b.report("prelude send failed; initiation not sent")
				return err
			}
		}
	}
	if initiation && g != nil {
		g.matched.Store(false)
		g.sender.Store(uint64(binary.LittleEndian.Uint32(bufs[0][offset+4:]))+1)
	}
	err := b.StdNetBind.Send(bufs, ep, offset)
	if initiation && g != nil {
		if err == nil && g.txOK.CompareAndSwap(false, true) {
			b.report("handshake initiation sent")
		} else if err != nil && g.txFailed.CompareAndSwap(false, true) {
			b.report("handshake initiation send failed")
		}
	}
	return err
}
