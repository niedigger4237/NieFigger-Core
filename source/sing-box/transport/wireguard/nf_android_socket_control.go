package wireguard

import (
	"syscall"

	"github.com/sagernet/sing/common/control"
)

// Keep existing socket protection first. Bind only this endpoint's native
// WireGuard socket to the Android underlay; do not affect other dialers.
func nfAndroidWireGuardSocketControl(base control.Func, bind func(int) error) control.Func {
	if bind == nil {
		return base
	}
	return control.Append(base, func(network, address string, raw syscall.RawConn) error {
		return control.Raw(raw, func(fd uintptr) error {
			return bind(int(fd))
		})
	})
}
