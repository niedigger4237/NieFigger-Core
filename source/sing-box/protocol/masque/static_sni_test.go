package masque

import (
	"testing"

	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/option"
)

func TestNFMasqueStaticSNISelection(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts option.MASQUEOutboundOptions
		want string
	}{
		{"legacy", option.MASQUEOutboundOptions{}, cloudflare.ConnectSNI},
		{"legacy L4", option.MASQUEOutboundOptions{UseL4Proxy: true}, cloudflare.L4ConnectSNI},
		{"static H3", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}}, "www.cloudflare.com"},
		{"static H2", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}, UseHTTP2: true}, "www.cloudflare.com"},
		{"static Auto", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}, AutoHTTP2: true}, "www.cloudflare.com"},
		{"explicit", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}, MASQUEOutboundTLSOptionsContainer: option.MASQUEOutboundTLSOptionsContainer{TLS: &option.MASQUEOutboundTLSOptions{ServerName: "example.com"}}}, "example.com"},
		{"explicit old name", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}, MASQUEOutboundTLSOptionsContainer: option.MASQUEOutboundTLSOptionsContainer{TLS: &option.MASQUEOutboundTLSOptions{ServerName: cloudflare.ConnectSNI}}}, cloudflare.ConnectSNI},
		{"empty TLS", option.MASQUEOutboundOptions{Credentials: &option.MASQUEStaticCredentials{}, MASQUEOutboundTLSOptionsContainer: option.MASQUEOutboundTLSOptionsContainer{TLS: &option.MASQUEOutboundTLSOptions{}}}, "www.cloudflare.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := masqueServerName(tc.opts); got != tc.want {
				t.Fatalf("server name = %q, want %q", got, tc.want)
			}
		})
	}
}
