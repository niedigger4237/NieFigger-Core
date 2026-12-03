package route

import (
	"errors"
	"net"
)

// gVisor reports ErrNotConnected as a plain error inside net.OpError
// when a TCP endpoint no longer accepts Shutdown. Only use this helper
// for CloseWrite errors after a successful copy, not I/O errors.
func isDisconnectedTCPHalfClose(err error) bool {
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "close" && opErr.Net == "tcp" &&
		opErr.Err != nil && opErr.Err.Error() == "endpoint not connected"
}
