//go:build windows

package conn

import (
	"bytes"
	"fmt"
	"net"
	"testing"
	"time"
)

// The native RIO transport must not alter an AWG message header or any
// other datagram bytes. WARP reserved normalization belongs to device.
func TestNFWinRingPreservesDatagrams(t *testing.T) {
	bind := NewWinRingBind(nil)
	if _, ok := bind.(*WinRingBind); !ok {
		t.Skip("Windows Registered I/O unavailable")
	}
	receivers, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if len(receivers) != 2 {
		t.Fatalf("expected IPv4 and IPv6 receivers, got %d", len(receivers))
	}
	for i, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			network := "udp4"
			if i == 1 {
				network = "udp6"
			}
			sender, err := net.DialTimeout(network, net.JoinHostPort(addr, fmt.Sprint(port)), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer sender.Close()
			if err := sender.SetWriteDeadline(time.Now().Add(2*time.Second)); err != nil {
				t.Fatal(err)
			}
			// Nonzero upper header bytes and payload must survive intact.
			payload := []byte{0xa0, 0x0f, 0x45, 0x67, 1, 2, 3, 4, 5, 6, 7, 8}
			if _, err := sender.Write(payload); err != nil {
				t.Fatal(err)
			}
			type result struct {
				data []byte
				err error
			}
			done := make(chan result, 1)
			go func() {
				buf := make([]byte, 2048)
				sizes := make([]int, 1)
				eps := make([]Endpoint, 1)
				n, err := receivers[i]([][]byte{buf}, sizes, eps)
				if err == nil && (n != 1 || sizes[0] < 0 || sizes[0] > len(buf)) {
					err = fmt.Errorf("invalid receive result: %d/%d", n, sizes[0])
				}
				if err != nil {
					done <- result{err: err}
					return
				}
				done <- result{data: buf[:sizes[0]]}
			}()
			select {
			case got := <-done:
				if got.err != nil {
					t.Fatal(got.err)
				}
				if !bytes.Equal(got.data, payload) {
					t.Fatalf("datagram changed: got %x, want %x", got.data, payload)
				}
			case <-time.After(5*time.Second):
				_ = bind.Close()
				t.Fatal("native receive timed out")
			}
		})
	}
}
