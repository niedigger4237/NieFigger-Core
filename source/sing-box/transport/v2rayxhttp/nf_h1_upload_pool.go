package xhttp

import (
    "net"
    "sync"
)

// Unlike sync.Pool, every retained or borrowed raw socket has an explicit
// owner. The zero value is ready for use. Limit idle retention, not concurrency.
const nfH1MaxIdleUploads = 32

type nfH1UploadPool struct {
    mu sync.Mutex
    closed bool
    idle []*H1Conn
    active map[*H1Conn]struct{}
}

func (p *nfH1UploadPool) take() (*H1Conn, error) {
    p.mu.Lock()
    defer p.mu.Unlock()
    if p.closed { return nil, net.ErrClosed }
    if len(p.idle) == 0 { return nil, nil }
    last := len(p.idle)-1
    c := p.idle[last]
    p.idle[last] = nil
    p.idle = p.idle[:last]
    p.active[c] = struct{}{}
    return c, nil
}

// Dial is outside the lock. A socket arriving after closure is disposed.
func (p *nfH1UploadPool) adopt(c *H1Conn) bool {
    p.mu.Lock()
    if p.closed {
        p.mu.Unlock()
        _ = c.Close()
        return false
    }
    if p.active == nil { p.active = make(map[*H1Conn]struct{}) }
    p.active[c] = struct{}{}
    p.mu.Unlock()
    return true
}

func (p *nfH1UploadPool) release(c *H1Conn) {
    p.mu.Lock()
    if _, ok := p.active[c]; !ok {
        p.mu.Unlock()
        return // already disposed by close or discard
    }
    delete(p.active,c)
    keep := !p.closed && len(p.idle) < nfH1MaxIdleUploads
    if keep { p.idle = append(p.idle,c) }
    p.mu.Unlock()
    if !keep { _ = c.Close() }
}

func (p *nfH1UploadPool) discard(c *H1Conn) {
    p.mu.Lock()
    _, owned := p.active[c]
    delete(p.active,c)
    p.mu.Unlock()
    if owned { _ = c.Close() }
}

func (p *nfH1UploadPool) close() {
    p.mu.Lock()
    if p.closed { p.mu.Unlock(); return }
    p.closed = true
    sockets := p.idle
    for c := range p.active { sockets = append(sockets,c) }
    p.idle = nil
    p.active = nil
    p.mu.Unlock()
    for _, c := range sockets { _ = c.Close() }
}
