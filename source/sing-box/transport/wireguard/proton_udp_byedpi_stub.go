//go:build !linux

package wireguard

import (
	"errors"
	"net/netip"
	"syscall"
)

func sendByeDPIPrelude(syscall.RawConn, netip.AddrPort) error {
	return errors.New("byedpi: unsupported platform")
}

func (b *ProtonUDPByeDPIBind) reportSocketState() {}

func (b *ProtonUDPByeDPIBind) s13NetworkID(bool) string { return "" }
