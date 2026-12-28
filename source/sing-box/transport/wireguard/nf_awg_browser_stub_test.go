//go:build !with_utls

package wireguard

import "testing"

func TestNFAWGBrowserUnavailable(t *testing.T) {
	for _, browser:=range []string{"chrome","firefox"} {
		if b,err:=nfQUICBrowserHello("example.com",make([]byte,8),browser);b!=nil||err==nil {
			t.Fatal("browser silently downgraded without uTLS")
		}
	}
}
