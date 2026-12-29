package masque

import (
	"io"
	"sync"
)

// Like the H3 closer, the returned outer handle also owns the packet stream.
// Closing only the transport must release the request pipe and its context.
// Keep the order used by tunnelSession.close to interrupt blocked I/O.
func h2SessionCloser(transport io.Closer, packets *h2IpConn) io.Closer {
	return closerFunc(sync.OnceValue(func() error {
		err := transport.Close()
		_ = packets.Close() // tunnelSession collects this error through its IpConn
		return err
	}))
}
