//go:build with_quic

package v2rayquic

import (
	"context"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.V2RayMultiplexClientTransport = (*Client)(nil)

type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	tlsConfig  tls.Config
	quicConfig *quic.Config
	connAccess sync.Mutex
	conn       common.TypedValue[*clientConnection]
	pending    chan struct{}
	cancelDial context.CancelCauseFunc
	closeIdle  atomic.Bool
}

type clientConnection struct {
	*quic.Conn
	closeUDP  func()
	access    sync.Mutex
	streams   int
	closed    bool
	closeIdle *atomic.Bool
}

func (c *clientConnection) active() bool {
	c.access.Lock()
	closed := c.closed
	c.access.Unlock()
	return !closed && !common.Done(c.Context())
}

func (c *clientConnection) acquireStream() bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return false
	}
	c.streams++
	return true
}

func (c *clientConnection) releaseStream(keepSession bool) {
	c.access.Lock()
	c.streams--
	closed := c.closeIdle.Load() && !keepSession && c.streams == 0 && c.markClosedLocked()
	c.access.Unlock()
	if closed {
		c.CloseWithError(0, "")
	}
}

func (c *clientConnection) markClosedLocked() bool {
	if c.closed {
		return false
	}
	c.closed = true
	return true
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayQUICOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	quicConfig := &quic.Config{
		DisablePathMTUDiscovery: !C.IsLinux && !C.IsWindows,
	}
	if len(tlsConfig.NextProtos()) == 0 {
		tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
	}
	return &Client{
		ctx:        ctx,
		dialer:     dialer,
		serverAddr: serverAddr,
		tlsConfig:  tlsConfig,
		quicConfig: quicConfig,
	}, nil
}

// Only one caller builds a session. Waiters can leave independently, and
// reset can cancel the dial without waiting on a mutex held over network I/O.
func (c *Client) offer(ctx context.Context) (*clientConnection, error) {
	for {
		c.connAccess.Lock()
		if err := ctx.Err(); err != nil {
			c.connAccess.Unlock()
			return nil, err
		}
		if conn := c.conn.Load(); conn != nil && conn.active() {
			c.connAccess.Unlock()
			return conn, nil
		}
		if pending := c.pending; pending != nil {
			c.connAccess.Unlock()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-pending:
				continue
			}
		}
		dialCtx, cancel := context.WithCancelCause(c.ctx)
		c.pending = make(chan struct{})
		c.cancelDial = cancel
		c.connAccess.Unlock()

		stop := context.AfterFunc(ctx, func() { cancel(ctx.Err()) })
		conn, err := c.offerNew(dialCtx)
		stop()
		c.connAccess.Lock()
		if cause := context.Cause(dialCtx); cause != nil {
			err = cause
		} else if ctx.Err() != nil {
			err = ctx.Err()
		}
		cancel(nil)
		if err == nil {
			c.conn.Store(conn)
		}
		close(c.pending)
		c.pending = nil
		c.cancelDial = nil
		c.connAccess.Unlock()
		if err != nil && conn != nil {
			conn.CloseWithError(0, "")
			conn.closeUDP()
			return nil, err
		}
		return conn, err
	}
}

func (c *Client) offerNew(ctx context.Context) (*clientConnection, error) {
	udpConn, err := c.dialer.DialContext(ctx, "udp", c.serverAddr)
	if err != nil {
		return nil, err
	}
	quicConn, err := qtls.Dial(ctx, udpConn, c.tlsConfig, c.quicConfig)
	if err != nil {
		udpConn.Close()
		return nil, err
	}
	// quic-go does not take ownership of the conn passed to Dial:
	// when the connection ends it only stops reading.
	closeUDP := sync.OnceFunc(func() { _ = udpConn.Close() })
	go func() {
		<-quicConn.Context().Done()
		closeUDP()
	}()
	return &clientConnection{Conn: quicConn, closeIdle: &c.closeIdle, closeUDP: closeUDP}, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	for {
		conn, err := c.offer(ctx)
		if err != nil {
			return nil, err
		}
		if !conn.acquireStream() {
			continue
		}
		stream, err := conn.OpenStream()
		if err != nil {
			conn.releaseStream(false)
			return nil, err
		}
		keepSession := adapter.KeepSessionFromContext(ctx)
		return &StreamWrapper{Conn: conn.Conn, Stream: stream, onClose: func() { conn.releaseStream(keepSession) }}, nil
	}
}

func (c *Client) MultiplexEnabled() bool {
	return true
}

func (c *Client) SetKeepIdleConnections(keep bool) {
	c.closeIdle.Store(!keep)
	if !keep {
		c.CloseIdleConnections()
	}
}

func (c *Client) CloseIdleConnections() {
	conn := c.conn.Load()
	if conn == nil {
		return
	}
	conn.access.Lock()
	closed := conn.streams == 0 && conn.markClosedLocked()
	conn.access.Unlock()
	if closed {
		conn.CloseWithError(0, "")
	}
}

func (c *Client) Close() error {
	c.connAccess.Lock()
	if c.cancelDial != nil {
		c.cancelDial(net.ErrClosed)
	}
	conn := c.conn.Swap(nil)
	c.connAccess.Unlock()
	if conn != nil {
		conn.CloseWithError(0, "")
		conn.closeUDP()
	}
	return nil
}
