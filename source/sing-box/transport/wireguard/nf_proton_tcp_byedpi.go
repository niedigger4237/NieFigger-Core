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
type protonTCPByeDPIDialer struct { N.Dialer }

func (d *protonTCPByeDPIDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, dest)
	if err != nil || c == nil {
		return c, err
	}
	return &protonTCPByeDPIConn{Conn: c}, nil
}

// ProtonTCPBind serializes writes and creates a new wrapper on reconnect.
// Split writes do not guarantee separate segments on every network.
type protonTCPByeDPIConn struct {
	net.Conn
	started bool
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
