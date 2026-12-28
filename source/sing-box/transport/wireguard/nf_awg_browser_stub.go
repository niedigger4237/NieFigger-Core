//go:build !with_utls

package wireguard

import "errors"

func nfQUICBrowserHello(_ string, _ []byte, _ string) ([]byte,error) {
	return nil,errors.New("amnezia: QUIC browser profile requires with_utls")
}
