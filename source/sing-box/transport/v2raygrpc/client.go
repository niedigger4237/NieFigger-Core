package v2raygrpc

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

var _ adapter.V2RayClientTransport = (*Client)(nil)

type Client struct {
	ctx         context.Context
	dialer      N.Dialer
	serverAddr  string
	serviceName string
	dialOptions []grpc.DialOption
	conn        *grpc.ClientConn
	pending     chan struct{}
	cancelDial  context.CancelCauseFunc
	connAccess  sync.Mutex
}

func NewClient(ctx context.Context, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayGRPCOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	var dialOptions []grpc.DialOption
	if tlsConfig != nil {
		if len(tlsConfig.NextProtos()) == 0 {
			tlsConfig.SetNextProtos([]string{http2.NextProtoTLS})
		}
		dialOptions = append(dialOptions, grpc.WithTransportCredentials(NewTLSTransportCredentials(tlsConfig)))
		if options.Authority == "" && tlsConfig.ServerName() != "" {
			dialOptions = append(dialOptions, grpc.WithAuthority(tlsConfig.ServerName()))
		}
	} else {
		dialOptions = append(dialOptions, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}
	if options.Authority != "" {
		dialOptions = append(dialOptions, grpc.WithAuthority(options.Authority))
	}
	if options.IdleTimeout > 0 {
		dialOptions = append(dialOptions, grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                time.Duration(options.IdleTimeout),
			Timeout:             time.Duration(options.PingTimeout),
			PermitWithoutStream: options.PermitWithoutStream,
		}))
	}
	dialOptions = append(dialOptions, grpc.WithConnectParams(grpc.ConnectParams{
		Backoff: backoff.Config{
			BaseDelay:  500 * time.Millisecond,
			Multiplier: 1.5,
			Jitter:     0.2,
			MaxDelay:   19 * time.Second,
		},
		MinConnectTimeout: 5 * time.Second,
	}))
	dialOptions = append(dialOptions, grpc.WithContextDialer(func(ctx context.Context, server string) (net.Conn, error) {
		return dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(server))
	}))
	//nolint:staticcheck
	dialOptions = append(dialOptions, grpc.WithReturnConnectionError())
	return &Client{
		ctx:         ctx,
		dialer:      dialer,
		serverAddr:  serverAddr.String(),
		serviceName: options.ServiceName,
		dialOptions: dialOptions,
	}, nil
}

// WithReturnConnectionError makes DialContext block until a transport is
// ready. Only its owner and Close may cancel it. Other callers can leave
// the wait independently without touching the shared connection.
func (c *Client) connect(ctx context.Context) (*grpc.ClientConn, error) {
	for {
		c.connAccess.Lock()
		if err := ctx.Err(); err != nil {
			c.connAccess.Unlock()
			return nil, err
		}
		if conn := c.conn; conn != nil && conn.GetState() != connectivity.Shutdown {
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

		stop := context.AfterFunc(ctx, func() { cancel(context.Cause(ctx)) })
		//nolint:staticcheck
		conn, err := grpc.DialContext(dialCtx, c.serverAddr, c.dialOptions...)
		stop()
		c.connAccess.Lock()
		if cause := context.Cause(dialCtx); cause != nil {
			err = cause
		} else if ctx.Err() != nil {
			err = ctx.Err()
		}
		cancel(nil)
		if err == nil {
			c.conn = conn
		}
		close(c.pending)
		c.pending = nil
		c.cancelDial = nil
		c.connAccess.Unlock()
		if err != nil && conn != nil {
			conn.Close()
			return nil, err
		}
		return conn, err
	}
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	clientConn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	client := NewGunServiceClient(clientConn).(GunServiceCustomNameClient)
	streamCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stopPropagation := context.AfterFunc(ctx, func() {
		cancel(context.Cause(ctx))
	})
	stream, err := client.TunCustomName(streamCtx, c.serviceName)
	if err != nil {
		stopPropagation()
		cancel(err)
		return nil, err
	}
	if !stopPropagation() {
		return nil, context.Cause(ctx)
	}
	return NewGRPCConn(stream, cancel), nil
}

func (c *Client) Close() error {
	c.connAccess.Lock()
	if c.cancelDial != nil {
		c.cancelDial(net.ErrClosed)
	}
	conn := c.conn
	c.conn = nil
	c.connAccess.Unlock()
	if conn != nil {
		conn.Close()
	}
	return nil
}
