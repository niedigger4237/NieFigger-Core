// Package nfreserved implements WARP's three reserved bytes for plain WireGuard.
package nfreserved

func Encode(value [3]byte) uint32 {
	return uint32(value[0]) | uint32(value[1])<<8 | uint32(value[2])<<16
}

func Write(packet []byte, reserved uint32) {
	if reserved == 0 || len(packet) < 4 || packet[0] < 1 || packet[0] > 4 {
		return
	}
	packet[1] = byte(reserved)
	packet[2] = byte(reserved >> 8)
	packet[3] = byte(reserved >> 16)
}

func Clear(packet []byte, reserved uint32) {
	if reserved != 0 && len(packet) >= 4 && packet[0] >= 1 && packet[0] <= 4 {
		clear(packet[1:4])
	}
}

// WriteBuffers preserves headroom and the authenticated payload.
// When disabled, it does not inspect or modify any buffer.
func WriteBuffers(buffers [][]byte, offset int, reserved uint32) {
	if reserved == 0 || offset < 0 {
		return
	}
	for _, buffer := range buffers {
		if len(buffer) >= offset {
			Write(buffer[offset:], reserved)
		}
	}
}
