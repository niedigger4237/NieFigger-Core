//go:build linux

package dialer

import (
	"errors"
	"net"
	"sync"
	"syscall"

	"golang.org/x/net/ipv4"
)

// A bounded recvmmsg ring for an already connected UDP socket, inspired by
// LX BatchReads (SPEC 021). No gather delay during the handshake or traffic.
// The descriptor remains hidden from quic-go by UnbindPacketConn.
func newMasqueBatchRead(udp *net.UDPConn) func([]byte) (int,error) {
	const count = 32
	const size = 2048
	socket := ipv4.NewPacketConn(udp)
	messages := make([]ipv4.Message,count)
	for i:=range messages { messages[i].Buffers = [][]byte{make([]byte,size)} }
	var mu sync.Mutex
	var next, available int
	var pending error
	disabled:=false
	return func(p []byte)(int,error) {
		mu.Lock()
		defer mu.Unlock()
		if next==available {
			if pending!=nil { err:=pending; pending=nil; return 0,err }
			if disabled || len(p)>size { return udp.Read(p) }
			n,err:=socket.ReadBatch(messages,0)
			if n<=0 {
				if errors.Is(err,syscall.ENOSYS) || errors.Is(err,syscall.EOPNOTSUPP) || errors.Is(err,syscall.EPERM) {
					disabled=true
					return udp.Read(p)
				}
				if err!=nil { return 0,err }
				return udp.Read(p)
			}
			next,available=0,n
			pending=err
		}
		msg:=&messages[next]
		next++
		return copy(p,msg.Buffers[0][:min(msg.N,size)]),nil
	}
}
