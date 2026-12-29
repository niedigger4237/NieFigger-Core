//go:build with_masque

package include

import (
	"testing"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/masque"
	"github.com/sagernet/sing/common/json"
)

// Configuration construction only. Never start the box: upstream MASQUE
// automatically contacts Cloudflare on Start.
func TestNFMasqueRegistryAndConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw string
		h2 bool
	}{
		{"h3", `{"log":{"disabled":true},"outbounds":[{"type":"masque","tag":"warp","system":false,"use_http2":false}],"route":{"final":"warp"}}`, false},
		{"h2", `{"log":{"disabled":true},"outbounds":[{"type":"masque","tag":"warp","system":false,"use_http2":true}],"route":{"final":"warp"}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := Context(t.Context())
			var opts option.Options
			if err := json.UnmarshalContext(ctx, []byte(tc.raw), &opts); err != nil {
				t.Fatal(err)
			}
			parsed, ok := opts.Outbounds[0].Options.(*option.MASQUEOutboundOptions)
			if !ok || parsed.UseHTTP2 != tc.h2 || parsed.System {
				t.Fatal("unexpected MASQUE options")
			}
			instance, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			defer instance.Close()
			out, ok := instance.Outbound().Outbound("warp")
			if !ok || out.Type() != C.TypeMASQUE {
				t.Fatal("MASQUE outbound missing")
			}
			if _, ok := out.(*masque.Outbound); !ok {
				t.Fatal("MASQUE implementation not linked")
			}
		})
	}
}
