package trafficcontrol

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
)

type nf024Outbound struct {
	adapter.Outbound
	tag string
}
func (o nf024Outbound) Tag() string { return o.tag }
func (o nf024Outbound) Type() string { return "direct" }

func TestNFPatch0024RoutedTrackerIntegration(t *testing.T) {
	reg := chainstats.NewRegistry()
	m := NewManager()
	m.ConfigureChainCounters(reg, []string{"exit","shared"}, map[string]string{"c-1-mapping-0-7":"shared"})
	ctx := context.Background()
	selector := nf024Outbound{tag:"selector"}
	exit := nf024Outbound{tag:"exit"}
	shared := nf024Outbound{tag:"shared"}
	metadata := func(in string, out adapter.Outbound) adapter.InboundContext {
		return adapter.InboundContext{Inbound:in, OutboundChain:[]adapter.Outbound{selector,out}}
	}

	a,b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3*time.Second))
	_ = b.SetDeadline(time.Now().Add(3*time.Second))
	c := m.RoutedConnection(ctx,a,metadata("tun-in",exit),nil,selector)
	defer c.Close()
	done := make(chan error,1)
	go func(){
		_,err := b.Write([]byte("abc"))
		if err == nil { _,err = io.ReadFull(b,make([]byte,5)) }
		done <- err
	}()
	if _,err := io.ReadFull(c,make([]byte,3)); err != nil { t.Fatal(err) }
	if _,err := c.Write([]byte("hello")); err != nil { t.Fatal(err) }
	if err := <-done; err != nil { t.Fatal(err) }
	if got := reg.Snapshot()["route:exit"]; got != (chainstats.Bytes{RX:5,TX:3}) { t.Fatal(got) }

	u,err := net.ListenPacket("udp4","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer u.Close()
	v,err := net.ListenPacket("udp4","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer v.Close()
	_ = u.SetDeadline(time.Now().Add(3*time.Second))
	_ = v.SetDeadline(time.Now().Add(3*time.Second))
	pc := m.RoutedPacketConnection(ctx,bufio.NewPacketConn(u),metadata("c-1-mapping-0-7",shared),nil,selector)
	defer pc.Close()
	if _,err := v.WriteTo([]byte("udp"),u.LocalAddr()); err != nil { t.Fatal(err) }
	payload := buf.New()
	_,err = pc.ReadPacket(payload)
	if err != nil { payload.Release(); t.Fatal(err) }
	if payload.Len() != 3 { payload.Release(); t.Fatal("unexpected packet size") }
	payload.Release()
	reply := buf.New()
	_,_ = reply.Write([]byte("reply"))
	if err := pc.WritePacket(reply,M.ParseSocksaddr(v.LocalAddr().String())); err != nil { t.Fatal(err) }
	if n,_,err := v.ReadFrom(make([]byte,32)); err != nil || n != 5 { t.Fatalf("reply: %d %v",n,err) }

	flow := m.RoutedFlow(ctx,metadata("tun-in",exit),nil,selector)
	flow.CountForward(7)
	flow.CountReverse(11)
	ignored := m.RoutedFlow(ctx,metadata("c-2-mapping-0-8",exit),nil,selector)
	ignored.CountForward(99)
	ignored.CountReverse(99)
	snapshot := reg.Snapshot()
	if snapshot["route:exit"] != (chainstats.Bytes{RX:16,TX:10}) ||
		snapshot["inbound:c-1-mapping-0-7"] != (chainstats.Bytes{RX:5,TX:3}) ||
		snapshot["route:shared"] != (chainstats.Bytes{}) { t.Fatal(snapshot) }
	// Unattached flows are not included in ordinary totals. Chain counters
	// are separate from the existing per-connection counters.
	if up,down := m.Total(); up != 6 || down != 10 { t.Fatalf("ordinary totals: %d %d",up,down) }
	if err := c.Close(); err != nil { t.Fatal(err) }
	if err := pc.Close(); err != nil { t.Fatal(err) }
	if up,down := m.Total(); up != 6 || down != 10 { t.Fatalf("closed totals: %d %d",up,down) }
}
