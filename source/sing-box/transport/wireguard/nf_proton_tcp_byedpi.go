package wireguard

import (
	"context"
	"io"
	"net"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Native, byte-preserving subset of the generic ByeDPI TCP split method.
// It operates on the first encoded Proton frame, not on WireGuard payloads.
// The original dialer retains all socket protection and routing ownership.
// No TLS, fake bytes, new socket, or external SOCKS process is introduced.
type protonTCPByeDPIDialer struct { N.Dialer; strategy string }

func (d *protonTCPByeDPIDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, dest)
	if err != nil || c == nil {
		return c, err
	}
	if d.strategy == "baseline" { return c, nil }
	return &protonTCPByeDPIConn{Conn: c, strategy: d.strategy}, nil
}

// ProtonTCPBind serializes writes and creates a new wrapper on reconnect.
// Split writes do not guarantee separate segments on every network.
type protonTCPByeDPIConn struct {
	net.Conn
	started bool
	strategy string
}

func (c *protonTCPByeDPIConn) Write(p []byte) (int, error) {
	if c.started || len(p) == 0 {
		return c.Conn.Write(p)
	}
	c.started = true
	// Split the initial framing header without changing its bytes.
	if len(p) < 2 {
		return c.Conn.Write(p)
	}
	if c.strategy == "split_multi" {
		// Preserve the record exactly, even when a write fails.
		return protonTCPSplitWrite(c.Conn, p, []int{1, 2})
	}
	n, err := c.Conn.Write(p[:1])
	if err != nil {
		return n, err
	}
	if n != 1 {
		return n, io.ErrShortWrite
	}
	m, err := c.Conn.Write(p[1:])
	if err == nil && m != len(p)-1 {
		err = io.ErrShortWrite
	}
	return n + m, err
}

func protonTCPSplitWrite(w io.Writer, p []byte, cuts []int) (int, error) {
	total := 0
	for _, end := range append(append([]int(nil), cuts...), len(p)) {
		if end <= total || end > len(p) { continue }
		n, err := w.Write(p[total:end])
		total += n
		if err != nil { return total, err }
		if total != end { return total, io.ErrShortWrite }
	}
	return total, nil
}

// Candidates are deliberately limited to byte-preserving record writes.
var protonTCPAdaptiveCandidates = [...]string{"baseline", "split", "split_multi"}

func validProtonTCPByeDPIStrategy(v string) bool {
	switch v {
	case "", "baseline", "split", "split_multi", "adaptive":
		return true
	}
	return false
}
