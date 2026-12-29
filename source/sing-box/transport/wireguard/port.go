package wireguard

import (
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/wireguard-go/device"
)

func (e *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	if e.managed != nil {
		// Address discovery must not allocate a cold stack.
		var v4, v6 netip.Addr
		for _, p := range e.options.Address {
			if p.Addr().Is4() {
				v4 = p.Addr()
			} else {
				v6 = p.Addr()
			}
		}
		return v4, v6
	}
	return e.tunDevice.Inet4Address(), e.tunDevice.Inet6Address()
}

func (e *Endpoint) PortMTU() uint32 {
	return e.options.MTU
}

func (e *Endpoint) WritePackets(packets [][]byte) error {
	if e.managed != nil {
		finish, err := e.pinPackets()
		if err != nil {
			return err
		}
		defer finish()
	}
	wgDevice := e.packetDevice.Load()
	if wgDevice == nil {
		return E.New("WireGuard device is not ready")
	}
	batch := acquireBatch(packets)
	defer batch.release()
	packetRefs := batch.valid
	if len(packetRefs) == 0 {
		return nil
	}
	unmatchedRefs := wgDevice.InputPackets(packetRefs)
	if len(unmatchedRefs) == 0 {
		return nil
	}
	state := e.returnDevice.state.Load()
	if state == nil {
		return nil
	}
	var replies [][]byte
	for _, packetRef := range unmatchedRefs {
		packet := packetRef.PacketSlices[0]
		var source netip.Addr
		if header.IPVersion(packet) == header.IPv4Version {
			source = e.tunDevice.Inet4Address()
		} else {
			source = e.tunDevice.Inet6Address()
		}
		reply, replyOk := tun.BuildUnreachable(packet, source, state.headroom)
		if replyOk {
			replies = append(replies, reply)
		}
	}
	if len(replies) > 0 {
		state.returnPath.ReturnPackets(replies)
	}
	return nil
}

func (e *Endpoint) AttachReturn(returnPath tun.Return) error {
	headroom := returnPath.ReturnHeadroom()
	if headroom > device.MessageTransportOffsetContent {
		return E.New("return path headroom ", headroom, " exceeds available ", device.MessageTransportOffsetContent)
	}
	if e.managed != nil {
		e.stateAccess.Lock()
		defer e.stateAccess.Unlock()
		if e.closed {
			return net.ErrClosed
		}
		e.managed.forwarding = true
		e.managed.stopTimer()
	}
	newState := &returnPathState{
		returnPath: returnPath,
		headroom:   headroom,
	}
	for {
		currentState := e.returnDevice.state.Load()
		if currentState != nil {
			if currentState.returnPath == returnPath {
				return nil
			}
			return E.New("return path already attached")
		}
		if e.returnDevice.state.CompareAndSwap(nil, newState) {
			return nil
		}
	}
}

func (e *Endpoint) DetachReturn(returnPath tun.Return) error {
	currentState := e.returnDevice.state.Load()
	if currentState != nil && currentState.returnPath == returnPath {
		e.returnDevice.state.CompareAndSwap(currentState, nil)
	}
	return nil
}

type returnPathState struct {
	returnPath tun.Return
	headroom   int
}

type returnDeviceWrapper struct {
	Device
	state atomic.Pointer[returnPathState]
}

func (d *returnDeviceWrapper) Write(bufs [][]byte, offset int) (int, error) {
	state := d.state.Load()
	if state == nil || len(bufs) == 0 {
		return d.Device.Write(bufs, offset)
	}
	packets := make([][]byte, len(bufs))
	for i, packet := range bufs {
		// wireguard-go leaves device.MessageTransportOffsetContent writable bytes in front of the decrypted packet.
		packets[i] = packet[offset-state.headroom:]
	}
	unconsumed := state.returnPath.ReturnPackets(packets)
	if len(unconsumed) == 0 {
		return 0, nil
	}
	if len(unconsumed) == len(bufs) {
		return d.Device.Write(bufs, offset)
	}
	remaining := make([][]byte, 0, len(unconsumed))
	searchIndex := 0
	for _, packet := range unconsumed {
		for searchIndex < len(bufs) && &packet[0] != &bufs[searchIndex][offset-state.headroom] {
			searchIndex++
		}
		if searchIndex == len(bufs) {
			break
		}
		remaining = append(remaining, bufs[searchIndex])
		searchIndex++
	}
	return d.Device.Write(remaining, offset)
}
