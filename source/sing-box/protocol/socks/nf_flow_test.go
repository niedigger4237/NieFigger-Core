package socks

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/androidcli/flowmeta"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

const nfFlowTestToken = "0123456789abcdef0123456789abcdef"

func TestNFPatch0009PrivateDispatch(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		flow, reject bool
	}{
		{"private", `{"listen":"127.0.0.1","users":[{"username":"__asterisk_flow_v1","password":"0123456789abcdef0123456789abcdef"}]}`, true, false},
		{"public", `{"listen":"0.0.0.0","users":[{"username":"__asterisk_flow_v1","password":"0123456789abcdef0123456789abcdef"}]}`, false, true},
		{"omitted", `{"users":[{"username":"__asterisk_flow_v1","password":"0123456789abcdef0123456789abcdef"}]}`, false, true},
		{"bad credential", `{"listen":"127.0.0.1","users":[{"username":"__asterisk_flow_v1","password":"short"}]}`, false, true},
		{"ordinary socks", `{"listen":"127.0.0.1","users":[{"username":"normal","password":"secret"}]}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var options option.SocksInboundOptions
			if err := json.Unmarshal([]byte(tc.config), &options); err != nil {
				t.Fatal(err)
			}
			in, err := NewInbound(context.Background(), nil, log.NewNOPFactory().Logger(), "test", options)
			if (err != nil) != tc.reject {
				t.Fatalf("unexpected error: %v", err)
			}
			if _, ok := in.(*flowInbound); ok != tc.flow {
				t.Fatalf("wrong inbound type: %T", in)
			}
		})
	}
}

type nfFlowRouter struct {
	adapter.Router
	calls chan nfFlowCall
}
type nfFlowCall struct {
	metadata adapter.InboundContext
	payload string
	header bool
	err error
}
func (r *nfFlowRouter) RouteConnectionEx(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, _ N.CloseHandlerFunc) {
	defer conn.Close()
	_, hasHeader := flowmeta.HeaderFromContext(ctx)
	b := make([]byte, 3)
	_, err := io.ReadFull(conn, b)
	r.calls <- nfFlowCall{metadata, string(b), hasHeader, err}
}

func TestNFPatch0008TCPMetadata(t *testing.T) {
	for _, uid := range []uint32{1012345, flowmeta.UnknownUID} {
		router := &nfFlowRouter{calls: make(chan nfFlowCall, 1)}
		in, err := newFlowInbound(context.Background(), router, log.NewNOPFactory().Logger(), "private", option.SocksInboundOptions{}, nfFlowTestToken)
		if err != nil {
			t.Fatal(err)
		}
		h := flowmeta.Header{Source: netip.MustParseAddrPort("192.0.2.2:12345"), Destination: netip.MustParseAddrPort("198.51.100.3:443"), UID: uid}
		wire, err := h.Marshal(nfFlowTestToken)
		if err != nil {
			t.Fatal(err)
		}
		client, server := net.Pipe()
		_ = client.SetDeadline(time.Now().Add(3*time.Second))
		go in.(*flowInbound).NewConnection(context.Background(), server, adapter.InboundContext{}, nil)
		_, err = client.Write(append(wire, 'a', 'b', 'c'))
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-router.calls:
			if got.err != nil || got.payload != "abc" || got.metadata.Source.AddrPort() != h.Source || got.metadata.Destination.AddrPort() != h.Destination || got.metadata.OriginDestination.AddrPort() != h.Destination {
				t.Fatalf("wrong routed metadata: %+v", got)
			}
			if uid == flowmeta.UnknownUID {
				if got.metadata.ProcessInfo != nil || !got.header {
					t.Fatal("unknown UID incorrectly resolved")
				}
			} else if got.metadata.ProcessInfo == nil || got.metadata.ProcessInfo.UserId != int32(uid) {
				t.Fatal("lost explicit Android UID")
			}
		case <-time.After(3*time.Second):
			t.Fatal("router was not called")
		}
	}
}
