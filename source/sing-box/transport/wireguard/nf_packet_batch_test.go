package wireguard

import (
	"fmt"
	"testing"

	"github.com/sagernet/wireguard-go/device"
)

// Exercise the real L3 boundary with an empty peer table. The unmatched
// branch includes its own allocations, but no encryption or socket I/O.
func BenchmarkNFS40WritePackets(b *testing.B) {
	for _, n := range []int{1, 16, 64} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			e := &Endpoint{returnDevice: new(returnDeviceWrapper)}
			e.packetDevice.Store(new(device.Device))
			packets := make([][]byte, n)
			for i := range packets {
				packets[i] = make([]byte, 1400)
				packets[i][0] = 0x45
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := e.WritePackets(packets); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestNFS40Batch(t *testing.T) {
	for _, size := range []int{1, 16, 64, 65, 1, 0} {
		packets := make([][]byte, size)
		for i := range packets {
			switch i % 4 {
			case 0:
				packets[i] = make([]byte, 20)
				packets[i][0] = 0x45
				packets[i][19] = byte(i)
			case 1:
				packets[i] = make([]byte, 40)
				packets[i][0] = 0x60
				packets[i][39] = byte(i)
			case 2:
				packets[i] = []byte{0x60}
			}
		}
		batch := acquireBatch(packets)
		got := 0
		for i, p := range packets {
			if i%4 > 1 {
				continue
			}
			if got >= len(batch.valid) {
				t.Fatal("valid packet missing")
			}
			r := batch.valid[got]
			if len(r.PacketSlices) != 1 || cap(r.PacketSlices) != 1 || &r.PacketSlices[0][0] != &p[0] || r.Destination[len(r.Destination)-1] != byte(i) {
				t.Fatal("destination, order or packet boundary changed")
			}
			got++
		}
		if got != len(batch.valid) {
			t.Fatal("invalid packets forwarded")
		}
		batch.reset()
		for _, r := range batch.refs {
			if r.PacketSlices != nil || r.Destination != nil {
				t.Fatal("retained packet")
			}
		}
		batch.release()
	}
}
