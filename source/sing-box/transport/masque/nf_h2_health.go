package masque

import (
	"context"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	aTLS "github.com/sagernet/sing/common/tls"

	"golang.org/x/net/http2"
)

const (
	h2ReadIdle    = 30 * time.Second
	h2PingTimeout = 15 * time.Second // x/net/http2 default
)

// Route RoundTrip through the public Transport so x/net accounts for its
// first use. Calling ClientConn.RoundTrip directly leaves it classified as
// unused during cleanup. This pool never dials, retries or shares a socket.
type h2SingleConn struct {
	slot atomic.Pointer[http2.ClientConn]
}

func (p *h2SingleConn) GetClientConn(_ *http.Request, _ string) (*http2.ClientConn, error) {
	cc := p.slot.Swap(nil)
	if cc == nil || !cc.ReserveNewRequest() {
		return nil, net.ErrClosed
	}
	return cc, nil
}

func (p *h2SingleConn) MarkDead(cc *http2.ClientConn) { p.slot.CompareAndSwap(cc, nil) }

// The pinned x/net read loop does not stop its private AfterFunc on exit.
// Own the same 30s idle / 15s PING policy on this CONNECT-IP socket only.
// Closing the socket stops this timer and cancels any outstanding PING.
type h2HealthConn struct {
	aTLS.Conn
	frames    h2ReadProgress // only x/net's single frame reader writes here
	closeOnce sync.Once
	closeErr  error

	mu         sync.Mutex
	closed     bool
	last       time.Time
	timer      *time.Timer
	timerOwner *atomic.Pointer[h2HealthConn]
	cancel     context.CancelFunc
	cc         *http2.ClientConn
}

func (c *h2HealthConn) start(cc *http2.ClientConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.timer != nil {
		return false
	}
	c.cc = cc
	c.last = time.Now()
	// Stop prevents future calls but the runtime may keep a stopped timer
	// on a scheduler heap. Capture only a detachable reference, never c or
	// an interior pointer to c. A callback already in flight checks closed
	// under mu and any outstanding Ping is canceled by stop.
	owner := new(atomic.Pointer[h2HealthConn])
	owner.Store(c)
	c.timerOwner = owner
	c.timer = time.AfterFunc(h2ReadIdle, func() {
		if conn := owner.Load(); conn != nil {
			conn.check()
		}
	})
	return true
}

func (c *h2HealthConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		c.stop()
	} else if c.frames.consume(b[:n]) {
		c.mu.Lock()
		c.last = time.Now()
		c.mu.Unlock()
	}
	return n, err
}

func (c *h2HealthConn) check() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	if delay := h2ReadIdle - time.Since(c.last); delay > 0 {
		c.timer.Reset(delay)
		c.mu.Unlock()
		return
	}
	cc := c.cc
	ctx, cancel := context.WithTimeout(context.Background(), h2PingTimeout)
	c.cancel = cancel
	c.mu.Unlock()

	// Never hold mu over Ping or Close. Either can wake the frame reader.
	err := cc.Ping(ctx)
	cancel()
	c.mu.Lock()
	c.cancel = nil
	closed := c.closed
	if !closed && err == nil {
		c.timer.Reset(max(0, h2ReadIdle-time.Since(c.last)))
	}
	c.mu.Unlock()
	if !closed && err != nil {
		_ = cc.Close()
	}
}

func (c *h2HealthConn) stopped() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *h2HealthConn) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.timer != nil {
		c.timerOwner.Store(nil)
		c.timerOwner = nil
		c.timer.Stop()
		c.timer = nil
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.cc = nil
}

func (c *h2HealthConn) Close() error {
	c.stop()
	c.closeOnce.Do(func() {
		// x/net's 250ms forced-close fallback only recognizes *tls.Conn.
		// Preserve that bound when wrapping the TLS socket.
		raw := c.Conn.NetConn()
		if raw != nil {
			timer := time.AfterFunc(250*time.Millisecond, func() { _ = raw.Close() })
			defer timer.Stop()
		}
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

// Count complete frames without keeping payload bytes or modifying the wire.
// A peer trickling a partial frame must not defer a PING indefinitely. x/net
// decodes a HEADERS/CONTINUATION sequence as a single MetaHeadersFrame.
type h2ReadProgress struct {
	header          [9]byte
	used, remaining int
}

func (p *h2ReadProgress) consume(b []byte) (complete bool) {
	for len(b) > 0 {
		if p.used < len(p.header) {
			n := copy(p.header[p.used:], b)
			p.used += n
			b = b[n:]
			if p.used < len(p.header) {
				break
			}
			p.remaining = int(p.header[0])<<16 | int(p.header[1])<<8 | int(p.header[2])
		}
		n := min(p.remaining, len(b))
		p.remaining -= n
		b = b[n:]
		if p.remaining > 0 {
			break
		}
		typ, flags := http2.FrameType(p.header[3]), http2.Flags(p.header[4])
		if (typ != http2.FrameHeaders && typ != http2.FrameContinuation) || flags.Has(http2.FlagHeadersEndHeaders) {
			complete = true
		}
		p.used = 0
	}
	return
}
