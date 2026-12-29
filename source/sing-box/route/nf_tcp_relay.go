package route

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	N "github.com/sagernet/sing/common/network"
)

// Only a successful FIN starts the idle clock. Match the system stack's
// transitory TCP window. Full-duplex connections never get a timer.
const halfClosedIdle = 4 * time.Minute

// tcpRelay sits above the outbound connection after handshake. The sing copy
// engine unwraps these counters before choosing splice or buffered I/O.
// Inspired by sing-box-lx SPEC 186. See docs/s38.md for the comparison.
type tcpRelay struct {
	net.Conn
	inbound                       net.Conn
	counter                       [1]N.CountFunc
	idle                          time.Duration
	armed                         atomic.Bool
	mu                            sync.Mutex
	last                          time.Time
	timer                         *time.Timer
	stopped                       bool
	inboundClosed, outboundClosed atomic.Bool
}

func newTCPRelay(inbound, outbound net.Conn, idle time.Duration) *tcpRelay {
	r := &tcpRelay{Conn: outbound, inbound: inbound, idle: idle}
	r.counter[0] = r.progress
	return r
}

func (r *tcpRelay) UnwrapReader() (io.Reader, []N.CountFunc) { return r.Conn, r.counter[:] }
func (r *tcpRelay) UnwrapWriter() (io.Writer, []N.CountFunc) { return r.Conn, r.counter[:] }

func (r *tcpRelay) progress(n int64) {
	if n <= 0 || !r.armed.Load() {
		return
	}
	r.mu.Lock()
	r.last = time.Now()
	r.mu.Unlock()
}

func (r *tcpRelay) halfClosed() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped || r.timer != nil {
		return
	}
	r.last = time.Now()
	r.armed.Store(true)
	r.timer = time.AfterFunc(r.idle, r.expire)
}

func (r *tcpRelay) expire() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	if remaining := r.idle - time.Since(r.last); remaining > 0 {
		r.timer.Reset(remaining)
		r.mu.Unlock()
		return
	}
	r.stopped = true
	r.mu.Unlock()
	r.shutdown()
}

// Closing an endpoint can call back into the manager. Never hold mu over Close.
func (r *tcpRelay) closeSide(inbound bool) {
	if inbound {
		if !r.inboundClosed.Swap(true) {
			r.inbound.Close()
		}
	} else if !r.outboundClosed.Swap(true) {
		r.Conn.Close()
	}
}

func (r *tcpRelay) shutdown() {
	r.mu.Lock()
	r.stopped = true
	r.armed.Store(false)
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.mu.Unlock()
	r.closeSide(false)
	r.closeSide(true)
}
