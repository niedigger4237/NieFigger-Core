package include

import (
	"strings"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"
)

func TestNFDesktopAdmission(t *testing.T) {
	const raw = `{"dns":{"servers":[{"type":"udp","tag":"resolver","server":"127.0.0.1","server_port":5300,"detour":"direct"}],"final":"resolver","nf_windows_persistent_dns":true,"nf_desktop_cache":{"entries":64,"ttl":60,"profile":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}},
"inbounds":[{"type":"http","tag":"desktop","listen":"127.0.0.1","listen_port":18761}],
"route":{"default_domain_resolver":"resolver","final":"selected","rules":[{"action":"resolve","server":"resolver"}]},
"outbounds":[{"type":"http","server":"127.0.0.1","server_port":20480,"tag":"selected"},{"type":"direct","tag":"direct"}]}`
	check := func(s string) error {
		ctx := service.ContextWithDefaultRegistry(Context(t.Context()))
		var opts option.Options
		if err := json.UnmarshalContext(ctx, []byte(s), &opts); err != nil {
			return err
		}
		b, err := box.New(box.Options{Context: ctx, Options: opts})
		if err == nil {
			_ = b.Close()
		}
		return err
	}
	if err := check(raw); err != nil {
		t.Fatal(err)
	}
	for _, edit := range [][2]string{{"127.0.0.1", "192.0.2.1"}, {"18761", "1234"}, {"5300", "18761"}, {"20480", "0-invalid"}, {"64", "513"}, {"true", "false"}, {`"ttl":60`, `"ttl":0`}, {`"detour":"direct"`, `"detour":"selected"`}, {`"listen":"127.0.0.1"`, `"listen":"0.0.0.0"`}} {
		if check(strings.Replace(raw, edit[0], edit[1], 1)) == nil {
			t.Fatalf("unexpected admission %v", edit)
		}
	}
}
