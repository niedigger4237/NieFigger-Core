package masque

import (
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

func TestNFS49Options(t *testing.T) {
	var o option.MASQUEOutboundOptions
	if err := json.Unmarshal([]byte(`{"use_http2":true}`), &o); err != nil || validateLifecycle(o) != nil || o.NFManagedClient || o.NFIdleSuspend != 0 || o.NFIdleTeardown != 0 {
		t.Fatal(err, o)
	}
	if err := json.Unmarshal([]byte(`{"credentials":{},"nf_managed_client":true,"nf_idle_suspend":"1m","nf_idle_teardown":"5m"}`), &o); err != nil {
		t.Fatal(err)
	}
	for _, h2 := range []bool{true, false} {
		o.UseHTTP2 = h2
		if err := validateLifecycle(o); err != nil {
			t.Fatal(err)
		}
	}
	for _, change := range []func(*option.MASQUEOutboundOptions){
		func(o *option.MASQUEOutboundOptions) { o.System = true },
		func(o *option.MASQUEOutboundOptions) { o.UseL4Proxy = true },
		func(o *option.MASQUEOutboundOptions) { o.AutoHTTP2 = true },
		func(o *option.MASQUEOutboundOptions) { o.Detour = "lower" },
		func(o *option.MASQUEOutboundOptions) { o.Credentials = nil },
		func(o *option.MASQUEOutboundOptions) { o.NFManagedClient = false },
		func(o *option.MASQUEOutboundOptions) { o.NFIdleSuspend = 0 },
		func(o *option.MASQUEOutboundOptions) { o.NFIdleTeardown = -1 },
		func(o *option.MASQUEOutboundOptions) { o.NFIdleSuspend = 1 },
	} {
		invalid := o
		change(&invalid)
		if validateLifecycle(invalid) == nil {
			t.Fatal("accepted unsafe lifecycle", invalid)
		}
	}
}
