// Added only to the test binary by build.py. No object in this registry
// strongly references a connection, its timer, or its buffers.
package http2

import (
	"bufio"
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"weak"
)

var NFHealthScheduled, NFHealthFired, NFPoolScheduled, NFPoolFired, NFReaders atomic.Int64

var nfProbe struct {
	sync.Mutex
	conn    []weak.Pointer[ClientConn]
	readers []weak.Pointer[bufio.Reader]
	writers []weak.Pointer[bufio.Writer]
	tls     []weak.Pointer[tls.Conn]
}

func NFReset(n int) {
	nfProbe.Lock()
	defer nfProbe.Unlock()
	nfProbe.conn = make([]weak.Pointer[ClientConn], 0, n)
	nfProbe.readers = make([]weak.Pointer[bufio.Reader], 0, n)
	nfProbe.writers = make([]weak.Pointer[bufio.Writer], 0, n)
	nfProbe.tls = make([]weak.Pointer[tls.Conn], 0, n)
	for _, v := range []*atomic.Int64{&NFHealthScheduled, &NFHealthFired, &NFPoolScheduled, &NFPoolFired} {
		v.Store(0)
	}
}

func nfObserve(cc *ClientConn) {
	nfProbe.Lock()
	defer nfProbe.Unlock()
	nfProbe.conn = append(nfProbe.conn, weak.Make(cc))
	nfProbe.readers = append(nfProbe.readers, weak.Make(cc.br))
	nfProbe.writers = append(nfProbe.writers, weak.Make(cc.bw))
}

func NFObserveTLS(c net.Conn) {
	nfProbe.Lock()
	defer nfProbe.Unlock()
	nfProbe.tls = append(nfProbe.tls, weak.Make(c.(*tls.Conn)))
}

func survivors[T any](set []weak.Pointer[T]) (n int) {
	for _, p := range set {
		if p.Value() != nil {
			n++
		}
	}
	return
}

func NFCounts() (int, int, int, int, int) {
	nfProbe.Lock()
	defer nfProbe.Unlock()
	return len(nfProbe.conn), survivors(nfProbe.conn), survivors(nfProbe.tls), survivors(nfProbe.readers), survivors(nfProbe.writers)
}
