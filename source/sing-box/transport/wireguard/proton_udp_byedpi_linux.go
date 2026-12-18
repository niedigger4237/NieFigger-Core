package wireguard

import (
	"encoding/binary"
	"net/netip"
	"syscall"
	"unsafe"

	"github.com/sagernet/wireguard-go/conn"
	"golang.org/x/sys/unix"
)

// Match the upstream default 64 zero bytes and hop limit of eight.
func sendByeDPIPrelude(raw syscall.RawConn, dst netip.AddrPort) error {
	oob := make([]byte, unix.CmsgSpace(4))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	h.SetLen(unix.CmsgLen(4))
	var to unix.Sockaddr
	if dst.Addr().Is4() {
		h.Level, h.Type = unix.IPPROTO_IP, unix.IP_TTL
		to = &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	} else {
		h.Level, h.Type = unix.IPPROTO_IPV6, unix.IPV6_HOPLIMIT
		to = &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	}
	binary.NativeEndian.PutUint32(oob[unix.CmsgLen(0):], 8)
	var sendErr error
	err := raw.Control(func(fd uintptr) { sendErr = unix.Sendmsg(int(fd), make([]byte, 64), oob, to, unix.MSG_DONTWAIT) })
	if err != nil {
		return err
	}
	return sendErr
}

// Route changes must invalidate the underlying StdNetEndpoint source cache.
func (b *ProtonUDPByeDPIBind) NativeRouteBind() *conn.StdNetBind {
	native, _ := b.Bind.(*conn.StdNetBind)
	return native
}
