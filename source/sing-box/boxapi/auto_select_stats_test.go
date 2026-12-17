package boxapi

import (
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/v2rayapi"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type dynamicStatsGroup struct{ adapter.PerConnectionGroup }

func (*dynamicStatsGroup) Tag() string { return "auto" }

type statsStream struct{ net.Conn }

func (statsStream) Read(p []byte) (int, error)  { return copy(p, "abc"), nil }
func (statsStream) Write(p []byte) (int, error) { return len(p), nil }

type statsPacket struct{ N.PacketConn }

func (statsPacket) ReadPacket(b *buf.Buffer) (M.Socksaddr, error) {
	_, err := b.Write([]byte("abcd"))
	return M.Socksaddr{}, err
}
func (statsPacket) WritePacket(b *buf.Buffer, _ M.Socksaddr) error { b.Release(); return nil }

func TestAutoSelectCounterAttribution(t *testing.T) {
	ctx := t.Context()
	selected := &nfTestOutbound{tag: "member"}
	// The live selector has already moved. Only the captured chain is valid.
	outer := &nfTestSelector{member: &nfTestOutbound{tag: "other"}}
	meta := adapter.InboundContext{OutboundChain: []adapter.Outbound{outer, &dynamicStatsGroup{}, selected}}
	for _, tags := range [][]string{{"other", "proxy", "auto", "member"}, {"other", "proxy", "auto"}, {"other", "proxy"}, {"other"}} {
		opts := option.V2RayStatsServiceOptions{Enabled: true, Outbounds: tags}
		sb := NewSbStatsService(opts)
		v2 := v2rayapi.NewStatsService(opts)
		for _, tracker := range []adapter.ConnectionTracker{sb, v2} {
			stream := tracker.RoutedConnection(ctx, statsStream{}, meta, nil, outer)
			if n, err := stream.Read(make([]byte, 3)); n != 3 || err != nil {
				t.Fatalf("read %v %v", n, err)
			}
			if _, err := stream.Write([]byte("hello")); err != nil {
				t.Fatal(err)
			}
			packet := tracker.RoutedPacketConnection(ctx, statsPacket{}, meta, nil, outer)
			buffer := buf.New()
			if _, err := packet.ReadPacket(buffer); err != nil {
				t.Fatal(err)
			}
			buffer.Release()
			if err := packet.WritePacket(buf.As([]byte("123456")), M.Socksaddr{}); err != nil {
				t.Fatal(err)
			}
			flow := tracker.RoutedFlow(ctx, meta, nil, selected)
			if flow != nil {
				flow.CountForward(7)
				flow.CountReverse(11)
			}
		}
		for _, tag := range []string{"other", "proxy", "auto", "member"} {
			want := len(tags) > 1 && tag == tags[len(tags)-1]
			for dir, count := range map[string]int64{"uplink": 14, "downlink": 22} {
				name := "outbound>>>" + tag + ">>>traffic>>>" + dir
				got, err := sb.GetStats(ctx, name, false)
				resp, err2 := v2.GetStats(ctx, &v2rayapi.GetStatsRequest{Name: name})
				if want && (err != nil || err2 != nil || got != count || resp.Stat.Value != count) {
					t.Fatalf("counter %q: %d,%v %v %v", name, got, resp, err, err2)
				}
				if !want && (err == nil || err2 == nil) {
					t.Fatalf("duplicate counter %q", name)
				}
			}
		}
	}
}
