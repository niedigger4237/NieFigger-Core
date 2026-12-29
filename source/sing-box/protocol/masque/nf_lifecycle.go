package masque

import (
	"errors"
	"time"

	"github.com/sagernet/sing-box/option"
)

func validateLifecycle(o option.MASQUEOutboundOptions) error {
	if o.NFIdleTeardown != 0 && (o.NFIdleSuspend == 0 || time.Duration(o.NFIdleTeardown) < time.Second) {
		return errors.New("nf_idle_teardown requires nf_idle_suspend and a duration of at least 1s")
	}
	if o.NFIdleSuspend != 0 && (!o.NFManagedClient || time.Duration(o.NFIdleSuspend) < time.Second) {
		return errors.New("nf_idle_suspend requires nf_managed_client and a duration of at least 1s")
	}
	if o.NFManagedClient && (o.System || o.UseL4Proxy || o.AutoHTTP2 || o.Detour != "" || o.Credentials == nil) {
		return errors.New("MASQUE nf_managed_client requires direct static userspace CONNECT-IP with fixed HTTP/2 or HTTP/3")
	}
	return nil
}
