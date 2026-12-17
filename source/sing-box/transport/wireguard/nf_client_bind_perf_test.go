package wireguard

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

type nfClientBindSink struct {
	net.PacketConn
	packets int
	bytes int
	short bool
	closed bool
}

func (s *nfClientBindSink) WriteTo(p []byte, _ net.Addr) (int, error) {
	s.packets++
	n := len(p)
	if s.short && n > 0 { n-- }
	s.bytes += n
	return n, nil
}
func (s *nfClientBindSink) Close() error { s.closed = true; return nil }

func nfClientBindWithSink(ctx context.Context, sink *nfClientBindSink) *ClientBind {
	bind := NewClientBind(ctx, log.NewNOPFactory().Logger(), nil, M.Socksaddr{})
	bind.conn.Store(&wireConn{PacketConn: sink, done: make(chan struct{})})
	return bind
}

func TestNFPatch0025ClientBindShortWrite(t *testing.T) {
	sink := &nfClientBindSink{short:true}
	bind := nfClientBindWithSink(t.Context(), sink)
	defer bind.Close()
	reg := chainstats.NewRegistry()
	bind.chainCounter = reg.Register("wg")
	ep, err := bind.ParseEndpoint("192.0.2.1:51820")
	if err != nil { t.Fatal(err) }
	if err := bind.Send([][]byte{[]byte("xxhello"), []byte("xxnext")}, ep, 2); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("expected short write, got %v", err)
	}
	if sink.packets != 1 || !sink.closed || reg.Snapshot()["wg"].TX != 4 {
		t.Fatal("short datagram was not retired or correctly accounted")
	}
}

func TestNFPatch0025ClientBindSendOffsets(t *testing.T) {
	sink := &nfClientBindSink{}
	bind := nfClientBindWithSink(t.Context(), sink)
	defer bind.Close()
	reg := chainstats.NewRegistry()
	bind.chainCounter = reg.Register("wg")
	ep, err := bind.ParseEndpoint("[2001:db8::1]:51820")
	if err != nil { t.Fatal(err) }
	// Send's loop also handles multiple buffers; current advertised batch size is 1.
	if err := bind.Send([][]byte{[]byte("xxabc"), []byte("xxhello")}, ep, 2); err != nil {
		t.Fatal(err)
	}
	if sink.packets != 2 || sink.bytes != 8 || reg.Snapshot()["wg"].TX != 8 {
		t.Fatal("datagram boundaries or offset accounting changed")
	}
}

// A no-I/O sink isolates the ClientBind hot path, excluding network,
// encryption and gVisor cost. Results are not link throughput estimates.
func BenchmarkNFClientBindSend(b *testing.B) {
	for _, host := range []string{"192.0.2.1:51820", "[2001:db8::1]:51820"} {
		b.Run(host, func(b *testing.B) {
			sink := &nfClientBindSink{}
			bind := nfClientBindWithSink(b.Context(), sink)
			defer bind.Close()
			ep, err := bind.ParseEndpoint(host)
			if err != nil { b.Fatal(err) }
			packets := [][]byte{make([]byte, 1312+16)}
			b.ReportAllocs()
			b.SetBytes(1312)
			for b.Loop() {
				if err := bind.Send(packets, ep, 16); err != nil { b.Fatal(err) }
			}
		})
	}
}
