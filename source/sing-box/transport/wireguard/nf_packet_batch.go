package wireguard

import (
	"sync"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/wireguard-go/device"
)

// InputPackets consumes packet slices synchronously. Unmatched references
// remain live until WritePackets finishes constructing the return packets.
type packetBatch struct {
	refs  []device.InputPacketRef
	valid []*device.InputPacketRef
}

const pooledBatchLimit = 64

var batches = sync.Pool{New: func() any { return new(packetBatch) }}

func acquireBatch(packets [][]byte) *packetBatch {
	b := batches.Get().(*packetBatch)
	if cap(b.refs) < len(packets) {
		b.refs = make([]device.InputPacketRef, len(packets))
		b.valid = make([]*device.InputPacketRef, 0, len(packets))
	}
	b.refs = b.refs[:len(packets)]
	for i, packet := range packets {
		if len(packet) == 0 {
			continue
		}
		var destination []byte
		switch header.IPVersion(packet) {
		case header.IPv4Version:
			if len(packet) < header.IPv4MinimumSize {
				continue
			}
			destination = header.IPv4(packet).DestinationAddressSlice()
		case header.IPv6Version:
			if len(packet) < header.IPv6MinimumSize {
				continue
			}
			destination = header.IPv6(packet).DestinationAddressSlice()
		default:
			continue
		}
		b.refs[i] = device.InputPacketRef{
			Destination:  destination,
			PacketSlices: packets[i : i+1 : i+1],
		}
		b.valid = append(b.valid, &b.refs[i])
	}

	return b
}

func (b *packetBatch) reset() {
	clear(b.refs)
	clear(b.valid)
	b.valid = b.valid[:0]
}

func (b *packetBatch) release() {
	if cap(b.refs) > pooledBatchLimit {
		return
	}
	b.reset()
	batches.Put(b)
}
