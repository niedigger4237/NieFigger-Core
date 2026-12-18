package wireguard

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"net/netip"
	"syscall"
	"unsafe"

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

// Reading socket options is diagnostic only; failure must not change routing.
func (b *ProtonUDPByeDPIBind) reportSocketState() {
	for _, v6 := range []bool{false, true} {
		raw, err := b.StdNetBind.S13SocketRawConn(v6)
		if err != nil {
			continue
		}
		family := "udp4"
		if v6 {
			family = "udp6"
		}
		mark, iface := "unavailable", "unavailable"
		err = raw.Control(func(fd uintptr) {
			if value, e := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK); e == nil {
				mark = fmt.Sprintf("0x%x", uint32(value))
			}
			if value, e := unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE); e == nil {
				iface = value
				if iface == "" {
					iface = "none"
				}
			}
		})
		if err == nil {
			b.report(fmt.Sprintf("native socket %s mark=%s interface=%s", family, mark, iface))
		}
	}
}

func (b *ProtonUDPByeDPIBind) s13NetworkID(v6 bool) string {
	raw, err := b.StdNetBind.S13SocketRawConn(v6)
	if err != nil { return "" }
	var iface string
	var mark int
	var optErr error
	err = raw.Control(func(fd uintptr) {
		iface,optErr = unix.GetsockoptString(int(fd),unix.SOL_SOCKET,unix.SO_BINDTODEVICE)
		if optErr == nil { mark,optErr = unix.GetsockoptInt(int(fd),unix.SOL_SOCKET,unix.SO_MARK) }
	})
	if err != nil || optErr != nil || iface == "" { return "" }
	nic,err := net.InterfaceByName(iface)
	if err != nil { return "" }
	addrs,err := nic.Addrs()
	if err != nil || len(addrs)==0 { return "" }
	values:=make([]string,0,len(addrs))
	for _,addr := range addrs { values=append(values,addr.String()) }
	sort.Strings(values)
	return fmt.Sprintf("%s|%d|%d|%s",iface,nic.Index,mark,strings.Join(values,","))
}
