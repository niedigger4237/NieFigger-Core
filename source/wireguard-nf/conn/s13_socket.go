package conn

import (
	"net"
	"syscall"
)

// S13SocketRawConn exposes the live, committed native socket only to the
// experimental transport. Unlike a cached control callback or integer fd, it
// remains safe to use across close and failed Open attempts. It never creates
// a socket or changes its options.
func (s *StdNetBind) S13SocketRawConn(ipv6 bool) (syscall.RawConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	socket := s.ipv4
	if ipv6 {
		socket = s.ipv6
	}
	if socket == nil {
		return nil, net.ErrClosed
	}
	return socket.SyscallConn()
}
