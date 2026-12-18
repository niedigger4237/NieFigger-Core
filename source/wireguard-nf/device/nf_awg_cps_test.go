package device

import (
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func nfCPSConfig(value byte) string {
	var b strings.Builder
	for i := 1; i <= 5; i++ {
		fmt.Fprintf(&b, "i%d=<b %02x><c>\n", i, value)
	}
	return b.String()
}

func TestNFAWGCPSConcurrentPublication(t *testing.T) {
	d := newUAPITestDevice()
	if err := d.IpcSet(nfCPSConfig(1)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if err := d.IpcSet(nfCPSConfig(byte(1 + i%2))); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for reader := 0; reader < 4; reader++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				packets := d.appendCPSPackets(nil, false)
				if len(packets) != 5 {
					t.Error("incomplete CPS snapshot")
					return
				}
				value := packets[0][MessageEncapsulatingTransportSize]
				for _, packet := range packets {
					payload := packet[MessageEncapsulatingTransportSize:]
					if len(payload) != 5 || payload[0] != value {
						t.Error("mixed CPS generations")
						return
					}
				}
				config, err := d.IpcGet()
				if err != nil {
					t.Error(err)
					return
				}
				if strings.Count(config, "<b 01><c>") != 5 && strings.Count(config, "<b 02><c>") != 5 {
					t.Error("mixed IPC snapshot")
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestNFAWGCPSCounterAndRollback(t *testing.T) {
	d := newUAPITestDevice()
	if err := d.IpcSet(nfCPSConfig(1)); err != nil {
		t.Fatal(err)
	}
	old := d.ipackets.Load()
	if err := d.IpcSet("i1=<b 02>\ni2=<r -1>\n"); err == nil || d.ipackets.Load() != old {
		t.Fatal("invalid CPS update partially published")
	}
	for _, spec := range []string{"<rc -1>", "<rd -1>", "<dz -1>", "<r 65508>", "<r 40000><r 40000>"} {
		if _, err := newObfChain(spec); err == nil {
			t.Errorf("accepted invalid length: %s", spec)
		}
	}
	const count = 64
	results := make(chan uint32, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			packets := d.appendCPSPackets(nil, true)
			if len(packets) != 4 {
				t.Error("dynamic I1 did not replace only slot 1")
				return
			}
			payload := packets[0][MessageEncapsulatingTransportSize:]
			results <- binary.BigEndian.Uint32(payload[1:])
			payload[0] = 99 // output buffer must not alias published bytes
		}()
	}
	wg.Wait()
	close(results)
	seen := make(map[uint32]bool)
	for value := range results {
		if value >= count || seen[value] {
			t.Errorf("counter repeated or outside range: %d", value)
		}
		seen[value] = true
	}
	if len(seen) != count {
		t.Fatal("lost concurrent counter updates")
	}
	if got := d.appendCPSPackets(nil, true)[0][MessageEncapsulatingTransportSize]; got != 1 {
		t.Fatal("published CPS bytes changed")
	}
	if err := d.IpcSet("i1=\n"); err != nil {
		t.Fatal(err)
	}
	if len(d.appendCPSPackets(nil, false)) != 4 || old[0] == nil || d.ipackets.Load()[1] != old[1] {
		t.Fatal("slot clear mutated old snapshot or reset unchanged chain")
	}
}
