package dialer

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	tun "github.com/sagernet/sing-tun"
)

func TestNFPatch0019RootDialSocketBinding(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer ln.Close()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer pc.Close()
	for _, tc := range []struct {
		network, address string
		retry bool
	}{
		{"tcp", ln.Addr().String(), true},
		{"udp", pc.LocalAddr().String(), true},
		{"tcp", ln.Addr().String(), false},
		{"udp", pc.LocalAddr().String(), false},
	} {
		t.Run(tc.network, func(t *testing.T) {
			var calls atomic.Int32
			bind := func(string, string, syscall.RawConn) error {
				if calls.Add(1) == 1 { return tun.ErrNoRoute }
				return nil
			}
			d := &DefaultDialer{nfRootHandoverRetry: tc.retry}
			d.dialer4.Control = bind
			d.dialer4.DisableTFO = true
			d.udpDialer4.Control = bind
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := d.DialContext(ctx, tc.network, M.ParseSocksaddr(tc.address))
			if conn != nil { defer conn.Close() }
			if tc.retry {
				if err != nil || conn == nil || calls.Load() != 2 {
					t.Fatalf("socket binding not re-executed: conn=%v err=%v calls=%d", conn, err, calls.Load())
				}
			} else if conn != nil || !errors.Is(err, tun.ErrNoRoute) || calls.Load() != 1 {
				t.Fatalf("non-root retry unexpectedly enabled: conn=%v err=%v calls=%d", conn, err, calls.Load())
			}
		})
	}
}
