package dialer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type nf023OutboundManager struct {
	adapter.OutboundManager
	out adapter.Outbound
}
func (m nf023OutboundManager) Outbound(tag string) (adapter.Outbound, bool) { return m.out, tag == "hop" }

type nf023Outbound struct {
	adapter.Outbound
	conn net.Conn
	err error
}
func (o *nf023Outbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) { return o.conn, o.err }

func TestNFPatch0023DetourBoundary(t *testing.T) {
	a,b := net.Pipe()
	defer a.Close()
	defer b.Close()
	_ = a.SetDeadline(time.Now().Add(3*time.Second))
	_ = b.SetDeadline(time.Now().Add(3*time.Second))
	ctx := service.ContextWithDefaultRegistry(context.Background())
	reg := chainstats.NewRegistry()
	service.MustRegisterPtr(ctx, reg)
	out := &nf023Outbound{conn:a}
	service.MustRegister[adapter.OutboundManager](ctx, nf023OutboundManager{out:out})
	options := Options{Context:ctx, Options:option.DialerOptions{Detour:"hop", NFChainCounter:"edge"}}
	d,err := NewWithOptions(options)
	if err != nil { t.Fatal(err) }
	c,err := d.DialContext(ctx,"tcp",M.ParseSocksaddr("192.0.2.1:443"))
	if err != nil { t.Fatal(err) }
	done := make(chan error,1)
	go func(){
		_,err := io.ReadFull(b,make([]byte,3))
		if err == nil { _,err = b.Write([]byte("hello")) }
		done <- err
	}()
	if _,err := c.Write([]byte("abc")); err != nil { t.Fatal(err) }
	if _,err := io.ReadFull(c,make([]byte,5)); err != nil { t.Fatal(err) }
	if err := <-done; err != nil { t.Fatal(err) }
	if got := reg.Snapshot()["edge"]; got != (chainstats.Bytes{RX:5,TX:3}) { t.Fatal(got) }
	out.err = errors.New("dial failure")
	out.conn = nil
	if c,err := d.DialContext(ctx,"tcp",M.ParseSocksaddr("192.0.2.1:443")); c != nil || !errors.Is(err,out.err) { t.Fatal("dial error changed") }
	options.Options.NFChainCounter = ""
	out.conn, out.err = a,nil
	plain,err := NewWithOptions(options)
	if err != nil { t.Fatal(err) }
	if c,err := plain.DialContext(ctx,"tcp",M.ParseSocksaddr("192.0.2.1:443")); err != nil || c != a { t.Fatal("ordinary detour wrapped") }
}
