package dialer

import (
	"io"
	"net"
	"syscall"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	N "github.com/sagernet/sing/common/network"
)

type udpConn struct {
	net.Conn
	rawConn syscall.RawConn
	batchRead func([]byte) (int, error)
}

func (c *udpConn) Read(b []byte) (n int, err error) {
	if c.batchRead != nil {
		n, err = c.batchRead(b)
	} else {
		n, err = c.Conn.Read(b)
	}
	if n == 0 && err == nil {
		var isEOF bool
		c.rawConn.Control(func(fd uintptr) {
			isEOF = control.IsUDPEOF(fd)
		})
		if isEOF {
			err = io.EOF
		}
	}
	return
}

// EnableMasqueBatchReads is called only on a newly dialled CONNECT-IP socket,
// before its first read. Keep all outer wrappers (tracking and counters) intact.
func (c *udpConn) EnableMasqueBatchReads() bool {
	if c.batchRead != nil { return true }
	udp, ok := c.Conn.(*net.UDPConn)
	if !ok || udp.RemoteAddr() == nil { return false }
	c.batchRead = newMasqueBatchRead(udp)
	return c.batchRead != nil
}

func (c *udpConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (c *udpConn) Upstream() any {
	return c.Conn
}

func (c *udpConn) ReaderReplaceable() bool {
	return true
}

func (c *udpConn) WriterReplaceable() bool {
	return true
}

var (
	_ syscall.Conn         = (*udpConn)(nil)
	_ common.WithUpstream  = (*udpConn)(nil)
	_ N.ReaderWithUpstream = (*udpConn)(nil)
	_ N.WriterWithUpstream = (*udpConn)(nil)
)
