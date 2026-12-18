package wireguard

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"runtime"
	"sync"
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
	f, p, e := b.Bind.Open(port)
	if e == nil {
		b.armed = b.fake
	}
	return f, p, e
}
func (b *ProtonUDPByeDPIBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.armed = false
	b.v4 = nil
	b.v6 = nil
	return b.Bind.Close()
}
func (b *ProtonUDPByeDPIBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	if b.fake && len(bufs) > 0 && offset >= 0 && len(bufs[0])-offset == 148 && binary.LittleEndian.Uint32(bufs[0][offset:]) == 1 {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.armed {
			dst, err := netip.ParseAddrPort(ep.DstToString())
			if err != nil {
				return err
			}
			raw := b.v4
			if dst.Addr().Is6() {
				raw = b.v6
			}
			if raw == nil {
				return errors.New("byedpi: no native socket")
			}
			if err = sendByeDPIPrelude(raw, dst); err != nil {
				return err
			}
			b.armed = false
		}
	}
	return b.Bind.Send(bufs, ep, offset)
}
