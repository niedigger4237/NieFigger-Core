package device

import "github.com/sagernet/wireguard-go/internal/nfreserved"

// SetNieFiggerReserved is called before the configured peer starts.
// Only plain, single-peer WireGuard can enable it.
func (device *Device) SetNieFiggerReserved(value [3]byte) {
	device.nfReserved.Store(nfreserved.Encode(value))
}

func nfClearReserved(packet []byte, reserved uint32) {
	nfreserved.Clear(packet, reserved)
}

func (device *Device) nfWriteReservedBuffers(buffers [][]byte) {
	nfreserved.WriteBuffers(buffers, MessageEncapsulatingTransportSize, device.nfReserved.Load())
}
