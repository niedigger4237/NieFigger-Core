package wireguard

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/wireguard-go/conn"
)

var _ conn.Bind = (*ClientBind)(nil)

type ClientBind struct {
	ctx         context.Context
	logger      logger.Logger
	bindCtx     context.Context
	bindDone    context.CancelFunc
	dialer      N.Dialer
	connAccess  sync.Mutex
	conn        atomic.Pointer[wireConn]
	done        chan struct{}
	destination M.Socksaddr
	chainCounter *chainstats.Counter
}

func NewClientBind(ctx context.Context, logger logger.Logger, dialer N.Dialer, destination M.Socksaddr) *ClientBind {
	return &ClientBind{
		ctx:         ctx,
		logger:      logger,
		dialer:      dialer,
		done:        make(chan struct{}),
		destination: destination,
	}
}

func (c *ClientBind) connect() (*wireConn, error) {
	serverConn := c.conn.Load()
	if serverConn != nil {
		select {
		case <-serverConn.done:
		default:
			return serverConn, nil
		}
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	select {
	case <-c.done:
		return nil, net.ErrClosed
	default:
	}
	serverConn = c.conn.Load()
	if serverConn != nil {
		select {
		case <-serverConn.done:
		default:
			return serverConn, nil
		}
	}
	udpConn, err := c.dialer.ListenPacket(c.bindCtx, c.destination)
	if err != nil {
		return nil, err
	}
	reopening := serverConn != nil
	serverConn = &wireConn{
		PacketConn: bufio.NewPacketConn(udpConn),
		done:       make(chan struct{}),
	}
	c.conn.Store(serverConn)
	if c.logger != nil {
		if reopening {
			c.logger.Info("WireGuard client bind: socket reopened; awaiting authenticated session or traffic")
		} else {
			c.logger.Info("WireGuard client bind: socket opened")
		}
	}
	return serverConn, nil
}

func (c *ClientBind) Open(port uint16) (fns []conn.ReceiveFunc, actualPort uint16, err error) {
	select {
	case <-c.done:
		c.done = make(chan struct{})
	default:
	}
	c.bindCtx, c.bindDone = context.WithCancel(c.ctx)
	return []conn.ReceiveFunc{c.receive}, 0, nil
}

func (c *ClientBind) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (count int, err error) {
	udpConn, err := c.connect()
	if err != nil {
		select {
		case <-c.done:
			return
		default:
		}
		c.logger.Error(E.Cause(err, "connect to server"))
		err = nil
		select {
		case <-c.done:
		case <-time.After(time.Second):
		}
		return
	}
	n, addr, err := udpConn.ReadFrom(packets[0])
	if err != nil {
		c.retireFailedSocket(udpConn, "read")
		select {
		case <-c.done:
		default:
			c.logger.Error(E.Cause(err, "read packet"))
			err = nil
		}
		return
	}
	if c.chainCounter != nil {
		c.chainCounter.AddRX(int64(n))
	}
	sizes[0] = n
	eps[0] = remoteEndpoint(M.SocksaddrFromNet(addr).Unwrap().AddrPort())
	count = 1
	return
}

func (c *ClientBind) Close() error {
	select {
	case <-c.done:
	default:
		close(c.done)
	}
	if c.bindDone != nil {
		c.bindDone()
	}
	c.connAccess.Lock()
	defer c.connAccess.Unlock()
	common.Close(common.PtrOrNil(c.conn.Load()))
	return nil
}

func (c *ClientBind) SetMark(mark uint32) error {
	return nil
}

func (c *ClientBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	udpConn, err := c.connect()
	if err != nil {
		// Stop retry throttling promptly when the bind is closed.
		select {
		case <-c.done:
		case <-time.After(time.Second):
		}
		return err
	}
	// All datagrams in this call use the same destination.
	destination := M.SocksaddrFromNetIP(netip.AddrPort(ep.(remoteEndpoint))).UDPAddr()
	for _, buf := range bufs {
		if offset > 0 {
			buf = buf[offset:]
		}
		var n int
		n, err = udpConn.WriteTo(buf, destination)
		if c.chainCounter != nil {
			c.chainCounter.AddTX(int64(n))
		}
		if err == nil && n != len(buf) {
			err = io.ErrShortWrite
		}
		if err != nil {
			c.retireFailedSocket(udpConn, "write")
			return err
		}
	}
	return nil
}

// Report retirement once, not on every concurrent failure of the same socket.
func (c *ClientBind) retireFailedSocket(socket *wireConn, stage string) {
	if socket.Close() != nil || c.logger == nil {
		return
	}
	select {
	case <-c.done:
		return
	default:
	}
	c.logger.Info("WireGuard client bind: socket retired after ", stage, " failure")
}

func (c *ClientBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return remoteEndpoint(ap), nil
}

func (c *ClientBind) BatchSize() int {
	return 1
}

type wireConn struct {
	net.PacketConn
	access sync.Mutex
	done   chan struct{}
}

func (w *wireConn) Close() error {
	w.access.Lock()
	defer w.access.Unlock()
	select {
	case <-w.done:
		return net.ErrClosed
	default:
	}
	w.PacketConn.Close()
	close(w.done)
	return nil
}

var _ conn.Endpoint = (*remoteEndpoint)(nil)

type remoteEndpoint netip.AddrPort

func (e remoteEndpoint) ClearSrc() {
}

func (e remoteEndpoint) SrcToString() string {
	return ""
}

func (e remoteEndpoint) DstToString() string {
	return netip.AddrPort(e).String()
}

func (e remoteEndpoint) DstToBytes() []byte {
	b, _ := netip.AddrPort(e).MarshalBinary()
	return b
}

func (e remoteEndpoint) DstIP() netip.Addr {
	return netip.AddrPort(e).Addr()
}

func (e remoteEndpoint) SrcIP() netip.Addr {
	return netip.Addr{}
}
