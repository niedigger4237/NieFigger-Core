package failover

import (
	"context"
	"io"
	"net"

	"github.com/gofrs/uuid/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.FailoverOutboundOptions](registry, C.TypeFailover, NewFailover)
}

type Failover struct {
	outbound.Adapter
	ctx       context.Context
	outbound  adapter.OutboundManager
	outbounds []adapter.Outbound
	logger    logger.ContextLogger
	dial      DialStrategy
	uotClient *uot.Client
}

func NewFailover(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.FailoverOutboundOptions) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing outbounds")
	}
	outboundRegistry := service.FromContext[adapter.OutboundRegistry](ctx)
	outbounds := make([]adapter.Outbound, len(options.Outbounds))
	for i, outboundOptions := range options.Outbounds {
		outbound, err := outboundRegistry.UnsafeCreateOutbound(ctx, router, logger, outboundOptions.Tag, outboundOptions.Type, outboundOptions.Options)
		if err != nil {
			return nil, err
		}
		outbounds[i] = outbound
	}
	dial, err := CreateStrategy(options.Strategy, outbounds, logger, options.Delay.Build())
	if err != nil {
		return nil, err
	}
	outbound := &Failover{
		Adapter:   outbound.NewAdapter(C.TypeFailover, tag, []string{N.NetworkTCP, N.NetworkUDP}, []string{}),
		ctx:       ctx,
		outbound:  service.FromContext[adapter.OutboundManager](ctx),
		outbounds: outbounds,
		logger:    logger,
		dial:      dial,
	}
	outbound.uotClient = &uot.Client{
		Dialer:  outbound,
		Version: uot.Version,
	}
	return outbound, nil
}

func (f *Failover) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	for _, outbound := range f.outbounds {
		lifecycle, isLifecycle := outbound.(adapter.Lifecycle)
		if !isLifecycle {
			continue
		}
		err := scope.Start("outbound/"+outbound.Type()+"["+outbound.Tag()+"]", lifecycle, stage)
		if err != nil {
			return err
		}
	}
	return nil
}

func (f *Failover) References() (outbounds []string, dnsServers []string) {
	for _, outbound := range f.outbounds {
		referrer, isReferrer := outbound.(adapter.Referrer)
		if isReferrer {
			referencedOutbounds, referencedDNSServers := referrer.References()
			outbounds = append(outbounds, referencedOutbounds...)
			dnsServers = append(dnsServers, referencedDNSServers...)
		} else {
			outbounds = append(outbounds, outbound.Dependencies()...)
		}
	}
	return outbounds, dnsServers
}

func (f *Failover) SetKeepIdleConnections(keep bool) {
	for _, outbound := range f.outbounds {
		keeper, isKeeper := outbound.(adapter.IdleConnectionKeeper)
		if isKeeper {
			keeper.SetKeepIdleConnections(keep)
		}
	}
}

func (f *Failover) CloseIdleConnections() {
	for _, outbound := range f.outbounds {
		keeper, isKeeper := outbound.(adapter.IdleConnectionKeeper)
		if isKeeper {
			keeper.CloseIdleConnections()
		}
	}
}

func (f *Failover) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP {
		return f.uotClient.DialContext(ctx, network, destination)
	}
	sessionUUID, err := uuid.NewV4()
	if err != nil {
		return nil, err
	}
	open := func(ctx context.Context, command byte) (net.Conn, error) {
		conn, err := f.dial(ctx, network, Destination)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
		err = WriteRequest(conn, &Request{Command: command, UUID: sessionUUID, Destination: destination})
		if err == nil && command == CommandReconnect {
			var status [1]byte
			_, err = io.ReadFull(conn, status[:])
			if err == nil && status[0] == StatusSessionNotFound {
				err = SessionNotFound
			}
		}
		if !stop() {
			return nil, ctx.Err()
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		return conn, nil
	}
	conn, err := open(ctx, CommandTCP)
	if err != nil {
		return nil, err
	}
	reconnect, stop := context.WithCancel(ctx)
	return NewFailoverConn(ctx, conn, func() (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(reconnect, C.TCPConnectTimeout)
		defer cancel()
		return open(dialCtx, CommandReconnect)
	}, stop), nil
}

func (f *Failover) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return f.uotClient.ListenPacket(ctx, destination)
}
