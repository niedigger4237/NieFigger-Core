package masque

import (
	"net"
	"syscall"
)

// Preserve quic-go's basic PacketConn path. If a future sing wrapper exposes
// syscall.Conn, do not hide it or alter the optimized socket path.
func (t *h3SetupTrace) observeUDP(conn net.PacketConn) net.PacketConn {
	if _, ok := conn.(syscall.Conn); ok { return conn }
	t.mu.Lock()
	t.udpObserved = true
	t.mu.Unlock()
	return &h3ObservedPacketConn{PacketConn:conn, trace:t}
}

type h3ObservedPacketConn struct {
	net.PacketConn
	trace *h3SetupTrace
}

func (c *h3ObservedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	t:=c.trace
	t.mu.Lock()
	if !t.stopped {
		if err==nil { t.udpReceived++ } else { t.udpReadErrors++ }
		if n>0 { t.udpReceivedBytes+=uint64(n) }
	}
	t.mu.Unlock()
	return n,addr,err
}

func (c *h3ObservedPacketConn) WriteTo(p []byte, addr net.Addr) (int,error) {
	n,err:=c.PacketConn.WriteTo(p,addr)
	t:=c.trace
	t.mu.Lock()
	if !t.stopped {
		if err==nil { t.udpSent++ } else { t.udpSendErrors++ }
		if n>0 { t.udpSentBytes+=uint64(n) }
	}
	t.mu.Unlock()
	return n,err
}
