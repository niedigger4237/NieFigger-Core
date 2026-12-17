package v2raygrpclite

import (
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"testing"
)

func TestAuthority(t *testing.T) {
	addr := M.ParseSocksaddr("127.0.0.1:443")
	for _, a := range []string{"", "edge.invalid", "edge.invalid:8443"} {
		var o option.V2RayTransportOptions
		if err := json.Unmarshal([]byte(`{"type":"grpc","authority":"`+a+`"}`), &o); err != nil {
			t.Fatal(err)
		}
		c := NewClient(t.Context(), nil, addr, o.GRPCOptions, nil).(*Client)
		want := a
		if want == "" {
			want = addr.String()
		}
		if c.host != want || c.serverAddr != addr {
			t.Fatal("authority changed target or port")
		}
	}
	for _, a := range []string{"user@host", "host/path", "host:65536", "host?x", "bad host"} {
		var o option.V2RayTransportOptions
		if json.Unmarshal([]byte(`{"type":"grpc","authority":"`+a+`"}`), &o) == nil {
			t.Fatal("accepted invalid authority")
		}
	}
}
