//go:build with_quic

package include

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Hold the same logical TCP streams and UDP associations across quiet intervals.
// Echo each datagram synchronously so both length and attribution are checked.
func TestNFS58LongSessions(t *testing.T) {
	start := time.Now()
	nfRuntimeSample(t, start, "start")
	if !t.Run("online", func(t *testing.T) {
		out := nfProtocolPair(t, "shadowsocks")
		target := nfEchoWithTimeout(t, 15*time.Minute)
		server, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer server.Close()
		var pairs []func(byte)
		for id := range 2 {
			tcp, err := out.DialContext(t.Context(), "tcp", target)
			if err != nil {
				t.Fatal(err)
			}
			defer tcp.Close()
			udp, err := out.ListenPacket(t.Context(), M.SocksaddrFromNet(server.LocalAddr()).Unwrap())
			if err != nil {
				t.Fatal(err)
			}
			defer udp.Close()
			pairs = append(pairs, func(seq byte) {
				deadline := time.Now().Add(5 * time.Second)
				_ = server.SetDeadline(deadline)
				_ = tcp.SetDeadline(deadline)
				_ = udp.SetDeadline(deadline)
				data := bytes.Repeat([]byte{seq, byte(id)}, 600)
				got := make([]byte, 4096)
				if n, err := tcp.Write(data); err != nil || n != len(data) {
					t.Fatal(n, err)
				}
				if _, err := io.ReadFull(tcp, got[:len(data)]); err != nil || !bytes.Equal(got[:len(data)], data) {
					t.Fatal("TCP echo", err)
				}
				if n, err := udp.WriteTo(data, server.LocalAddr()); err != nil || n != len(data) {
					t.Fatal(n, err)
				}
				n, peer, err := server.ReadFrom(got)
				if err != nil || !bytes.Equal(got[:n], data) {
					t.Fatal("UDP request", err)
				}
				if n, err = server.WriteTo(got[:n], peer); err != nil || n != len(data) {
					t.Fatal(n, err)
				}
				n, _, err = udp.ReadFrom(got)
				if err != nil || !bytes.Equal(got[:n], data) {
					t.Fatal("UDP reply", id, seq, err)
				}
			})
		}
		period, rounds := 10*time.Millisecond, 4
		if os.Getenv("NF58_SOAK") == "1" {
			period, rounds = 15*time.Second, 40
		}
		for i := 0; i <= rounds; i++ {
			time.Sleep(time.Until(start.Add(period * time.Duration(i))))
			pairs[0](byte(i))
			if i%8 == 0 || i == rounds {
				pairs[1](byte(i))
				nfRuntimeSample(t, start, fmt.Sprintf("echo%d", i))
			}
		}
	}) {
		t.FailNow()
	}
	time.Sleep(200 * time.Millisecond)
	nfRuntimeSample(t, start, "closed")
}
