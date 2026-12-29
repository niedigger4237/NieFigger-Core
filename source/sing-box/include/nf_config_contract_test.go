//go:build with_quic && with_wireguard && with_masque

package include

import (
	"reflect"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

// Registry and serialization contracts only. Do not start clients, fetch
// credentials, or dial the example destinations.
func TestNFS62ConfigRoundTrip(t *testing.T) {
	ctx := Context(t.Context())
	for _, raw := range []string{
		`{"type":"masque","tag":"warp","use_http2":true}`,
		`{"type":"vless","transport":{"type":"grpc","service_name":"echo"}}`,
		`{"type":"vless","transport":{"type":"xhttp","mode":"packet-up","x_padding_bytes":"100-200"}}`,
		`{"type":"vmess","server":"127.0.0.1","server_port":65535}`,
		`{"type":"trojan","server":"127.0.0.1","server_port":443}`,
		`{"type":"hysteria","server":"127.0.0.1","server_port":443}`,
		`{"type":"hysteria2","server":"127.0.0.1","server_port":443}`,
		`{"type":"tuic","server":"127.0.0.1","server_port":443}`,
		`{"type":"shadowsocks","method":"aes-128-gcm","server_port":1}`,
		`{"type":"ssh","server":"127.0.0.1","server_port":22}`,
		`{"type":"anytls","server":"127.0.0.1","server_port":443}`,
		`{"type":"mieru","transport":"TCP","server_port":65535}`,
	} {
		var before, after option.Outbound
		if err := json.UnmarshalContext(ctx, []byte(raw), &before); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		encoded, err := json.MarshalContext(ctx, &before)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.UnmarshalContext(ctx, encoded, &after); err != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("round trip %s -> %s: %v", raw, encoded, err)
		}
	}
	for _, raw := range []string{
		`{"type":"wireguard","address":["10.0.0.2/32"],"peers":[{"address":"192.0.2.1","port":51820,"reserved":[0,1,255]}]}`,
		`{"type":"wireguard","address":["2001:db8::1/128"],"amnezia":{"jc":2,"jmin":8,"jmax":16},"nf_awg_adaptive_recovery":true}`,
	} {
		var before, after option.Endpoint
		if err := json.UnmarshalContext(ctx, []byte(raw), &before); err != nil {
			t.Fatal(err)
		}
		encoded, err := json.MarshalContext(ctx, &before)
		if err != nil {
			t.Fatal(err)
		}
		if err = json.UnmarshalContext(ctx, encoded, &after); err != nil || !reflect.DeepEqual(before, after) {
			t.Fatalf("round trip %s -> %s: %v", raw, encoded, err)
		}
	}
	for _, raw := range []string{`{"type":"vless","server_port":65536}`, `{"type":"ssh","server_port":-1}`, `{"type":"tuic"`} {
		var out option.Outbound
		if err := json.UnmarshalContext(ctx, []byte(raw), &out); err == nil {
			t.Fatalf("unexpectedly accepted %s", raw)
		}
	}
}
