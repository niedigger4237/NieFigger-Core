//go:build with_quic && with_wireguard && with_masque && with_gvisor

package include

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

func TestNFS68OptIn(t *testing.T) {
	key := func() string { var b [32]byte; rand.Read(b[:]); return base64.StdEncoding.EncodeToString(b[:]) }
	wg := fmt.Sprintf(`"endpoints":[{"type":"wireguard","tag":"w","address":["10.0.0.2/32"],"private_key":"%s","peers":[{"public_key":"%s","address":"127.0.0.1","port":12345,"allowed_ips":["10.0.0.1/32"]}],`, key(), key())
	const pool = `"outbounds":[{"type":"direct","tag":"a"},{"type":"urltest","tag":"u","outbounds":["a"],`
	const masque = `"outbounds":[{"type":"masque",`
	const limit = `"experimental":{"nf_managed_wireguard_limit":1},`
	const lazy = `"nf_lazy_build":true,"nf_managed_client":true`
	for _, tc := range []struct{ name, fields, wantErr string }{
		{"default", "", ""},
		{"sticky", pool + `"nf_selection":"sticky","nf_sticky_hash":"host_port","nf_pool_tolerance":0}]`, ""},
		{"weight", pool + `"nf_selection":"bogus"}]`, "unknown URLTest"},
		{"hash", pool + `"nf_selection":"round_robin","nf_sticky_hash":"host"}]`, "nf_sticky_hash"},
		{"tolerance", pool + `"nf_pool_tolerance":0}]`, "nf_selection"},
		{"interrupt", pool + `"nf_selection":"sticky","interrupt_exist_connections":true}]`, "cannot interrupt"},
		{"masque-detour", masque + `"nf_managed_client":true,"detour":"a"}]`, "nf_managed_client"},
		{"masque-suspend", masque + `"nf_idle_suspend":"1s"}]`, "nf_idle_suspend"},
		{"wireguard-limit", limit + wg + lazy + `}]`, "nf_managed_wireguard_limit"},
		{"wireguard-managed", limit + wg + lazy + `,"nf_idle_suspend":"2s","nf_idle_teardown":"3s"}]`, ""},
		{"wireguard-idle", wg + `"nf_idle_teardown":"5s"}]`, "nf_idle_teardown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := Context(t.Context())
			var cfg option.Options
			if err := json.UnmarshalContext(ctx, []byte("{"+tc.fields+"}"), &cfg); err != nil {
				t.Fatal(err)
			}
			if tc.name == "default" || tc.name == "sticky" {
				encoded, err := json.MarshalContext(ctx, &cfg)
				if err != nil {
					t.Fatal(err)
				}
				if tc.name == "default" && strings.Contains(string(encoded), "nf_") {
					t.Fatal("experimental default")
				}
				if tc.name == "sticky" && !strings.Contains(string(encoded), `"nf_pool_tolerance":0`) {
					t.Fatal("lost explicit zero")
				}
			}
			b, err := box.New(box.Options{Options: cfg, Context: ctx})
			if b != nil {
				defer b.Close()
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected %s, got %v", tc.wantErr, err)
			}
		})
	}
}
