package wireguard

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

type nf025Dialer struct {
	N.Dialer
	calls atomic.Int32
}
func (d *nf025Dialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn,error) {
	d.calls.Add(1)
	return (&net.ListenConfig{}).ListenPacket(ctx,"udp4","127.0.0.1:0")
}

func TestNFPatch0025BindReopen(t *testing.T) {
	reg := chainstats.NewRegistry()
	server,err := net.ListenPacket("udp4","127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(5*time.Second))
	d := &nf025Dialer{}
	bind := NewClientBind(context.Background(),log.NewNOPFactory().Logger(),d,M.ParseSocksaddr(server.LocalAddr().String()))
	bind.chainCounter = reg.Register("wg")
	defer bind.Close()
	ep,err := bind.ParseEndpoint(server.LocalAddr().String())
	if err != nil { t.Fatal(err) }
	for i:=0;i<2;i++ {
		receivers,_,err := bind.Open(0)
		if err != nil || len(receivers)!=1 { t.Fatal(err) }
		if err := bind.Send([][]byte{[]byte("xxabc")},ep,2); err != nil { t.Fatal(err) }
		n,addr,err := server.ReadFrom(make([]byte,32))
		if err != nil || n!=3 { t.Fatalf("send %d %v",n,err) }
		if _,err := server.WriteTo([]byte("hello"),addr); err != nil { t.Fatal(err) }
		_ = bind.conn.Load().SetReadDeadline(time.Now().Add(3*time.Second))
		sizes := make([]int,1)
		n,err = receivers[0]([][]byte{make([]byte,32)},sizes,make([]conn.Endpoint,1))
		if n!=1 || err!=nil || sizes[0]!=5 { t.Fatalf("receive %d %v %v",n,err,sizes) }
		if err := bind.Close(); err != nil { t.Fatal(err) }
	}
	if got := reg.Snapshot()["wg"]; got != (chainstats.Bytes{RX:10,TX:6}) { t.Fatal(got) }
	if d.calls.Load()!=2 { t.Fatalf("socket reopen count %d",d.calls.Load()) }
}

type nf025PartialPacket struct {
	net.PacketConn
}
var nf025WriteError = errors.New("partial packet")
func (p *nf025PartialPacket) WriteTo([]byte,net.Addr)(int,error) { return 2,nf025WriteError }
func (p *nf025PartialPacket) Close()error { return nil }

func TestNFPatch0025PartialSendAccounting(t *testing.T) {
	reg:=chainstats.NewRegistry()
	bind:=NewClientBind(context.Background(),log.NewNOPFactory().Logger(),nil,M.Socksaddr{})
	bind.chainCounter=reg.Register("wg")
	bind.conn.Store(&wireConn{PacketConn:&nf025PartialPacket{},done:make(chan struct{})})
	ep,err:=bind.ParseEndpoint("127.0.0.1:12345")
	if err!=nil { t.Fatal(err) }
	if err:=bind.Send([][]byte{[]byte("xxabc"),[]byte("xxdef")},ep,2); !errors.Is(err,nf025WriteError) { t.Fatal(err) }
	if got:=reg.Snapshot()["wg"]; got!=(chainstats.Bytes{TX:2}) { t.Fatal(got) }
}
