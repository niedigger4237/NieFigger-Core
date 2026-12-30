package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/common/iponly"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/wireguard"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ adapter.OutboundWithPreferredRoutes = (*Endpoint)(nil)
	_ adapter.InterfaceUpdateListener     = (*Endpoint)(nil)
	_ adapter.OutboundWithMultiplex       = (*Endpoint)(nil)
	_ dialer.PacketDialerWithDestination  = (*Endpoint)(nil)
)

func RegisterEndpoint(registry *endpoint.Registry) {
	endpoint.Register[option.WireGuardEndpointOptions](registry, C.TypeWireGuard, NewEndpoint)
}

type Endpoint struct {
	endpoint.Adapter
	ctx            context.Context
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	logger         logger.ContextLogger
	localAddresses []netip.Prefix
	endpoint       *wireguard.Endpoint
	bindAccess     sync.Mutex
	started        atomic.Bool
	nfRootRebind   bool
	nfRootNetwork  nfRootBindNetwork
	nfRootDirty    bool
	nfVPNRestart   bool
	nfRootHandover atomic.Bool
	hdHelper       string
}

func NewEndpoint(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.WireGuardEndpointOptions) (adapter.Endpoint, error) {
	ep := &Endpoint{
		Adapter:        endpoint.NewAdapterWithDialerOptions(C.TypeWireGuard, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.DialerOptions),
		ctx:            ctx,
		router:         router,
		dnsRouter:      service.FromContext[adapter.DNSRouter](ctx),
		logger:         logger,
		localAddresses: options.Address,
	}
	hd, err := ep.detourOptions(options)
	if err != nil {
		return nil, err
	}
	if options.Detour != "" && options.ListenPort != 0 {
		return nil, E.New("`listen_port` is conflict with `detour`")
	}
	// Count at the WireGuard bind boundary instead of wrapping the detour.
	chainCounter, err := nfTakeChainCounter(ctx, &options.DialerOptions)
	if err != nil {
		return nil, err
	}
	outboundDialer, err := dialer.NewWithOptions(dialer.Options{
		Context: ctx,
		Options: options.DialerOptions,
		RemoteIsDomain: common.Any(options.Peers, func(it option.WireGuardPeer) bool {
			return !M.ParseAddr(it.Address).IsValid()
		}),
		ResolverOnDetour: true,
	})
	if err != nil {
		return nil, err
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	var amnezia *wireguard.AmneziaOptions
	if options.Amnezia != nil {
		amnezia = &wireguard.AmneziaOptions{
			JC:                     options.Amnezia.JC,
			JMin:                   options.Amnezia.JMin,
			JMax:                   options.Amnezia.JMax,
			S1:                     options.Amnezia.S1,
			S2:                     options.Amnezia.S2,
			S3:                     options.Amnezia.S3,
			S4:                     options.Amnezia.S4,
			H1:                     options.Amnezia.H1,
			H2:                     options.Amnezia.H2,
			H3:                     options.Amnezia.H3,
			H4:                     options.Amnezia.H4,
			IP:                     options.Amnezia.IP,
			ID:                     options.Amnezia.ID,
			IB:                     options.Amnezia.IB,
			I1:                     options.Amnezia.I1,
			I2:                     options.Amnezia.I2,
			I3:                     options.Amnezia.I3,
			I4:                     options.Amnezia.I4,
			I5:                     options.Amnezia.I5,
			HeaderProtectionKey:    options.Amnezia.HeaderProtectionKey,
			ContentPaddingAddition: options.Amnezia.ContentPaddingAddition,
			RekeyAfterTime:         options.Amnezia.RekeyAfterTime,
			RekeyTimeout:           options.Amnezia.RekeyTimeout,
			RejectAfterTime:        options.Amnezia.RejectAfterTime,
			KeepaliveTimeout:       options.Amnezia.KeepaliveTimeout,
			MaxHandshakeAttempts:   options.Amnezia.MaxHandshakeAttempts,
			RandomTrailers:         options.Amnezia.RandomTrailers,
			DisableCookies:         options.Amnezia.DisableCookies,
		}
	}
	networkManager := service.FromContext[adapter.NetworkManager](ctx)
	// Only direct Android CLI endpoints with automatic interface selection.
	ep.nfRootRebind = C.IsAndroid && service.FromContext[adapter.PlatformInterface](ctx) == nil &&
		networkManager.AutoDetectInterface() && networkManager.DefaultOptions().BindInterface == "" &&
		options.Detour == "" && options.BindInterface == "" && options.NetNs == "" &&
		options.Inet4BindAddress == nil && options.Inet6BindAddress == nil
	platform := service.FromContext[adapter.PlatformInterface](ctx)
	ep.nfVPNRestart = C.IsAndroid && platform != nil && platform.UsePlatformDefaultInterfaceMonitor() &&
		networkManager.AutoDetectInterface() && networkManager.DefaultOptions().BindInterface == "" &&
		options.Detour == "" && options.BindInterface == "" && options.NetNs == "" &&
		options.Inet4BindAddress == nil && options.Inet6BindAddress == nil
	if hd != nil && C.IsAndroid {
		sockets := hdvpn.Get(ctx,ep.hdHelper)
		if !hdvpn.Enabled || sockets==nil || platform==nil {
			return nil,E.New("HD3 requires a protected Android VPN, ROOT is unsupported")
		}
		outboundDialer=sockets
		ep.nfVPNRestart=false // Physical refresh invalidates the whole operation.
	}
	var androidSocketControl func(int) error
	if ep.nfVPNRestart {
		if binder, ok := platform.(interface{ BindAndroidWireGuardSocket(int) error }); ok {
			androidSocketControl = binder.BindAndroidWireGuardSocket
		}
	}
	recoveryPolicy := nfHandshakeRecoveryPolicy(len(options.Peers),options.DisablePauses,ep.nfRootRebind,ep.nfVPNRestart,androidSocketControl != nil)
	wgEndpoint, err := wireguard.NewEndpoint(wireguard.EndpointOptions{
		NFHandshakeDetour: hd,
		NFIdleTeardown: time.Duration(options.NFIdleTeardown),
		NFIdleSuspend: time.Duration(options.NFIdleSuspend),
		NFManagedClient: options.NFManagedClient,
		NFLazyBuild: options.NFLazyBuild,
		Transport: options.Transport,
		ProtonStealthServerName: options.ProtonStealthServerName,
		ProtonStealthRecordFragment: options.ProtonStealthRecordFragment,
		ProtonStealthPadding: options.ProtonStealthPadding,
		ProtonStealthFragment: options.ProtonStealthFragment,
		ProtonStealthFingerprint: options.ProtonStealthFingerprint,
		ProtonStealthTimeout: options.ProtonStealthTimeout,
		NFChainPeerCounter: options.NFChainPeerCounter,
		NFRootHandoverPending: ep.nfRootHandover.Load,
		Context:         ctx,
		Logger:          logger,
		AndroidSocketControl: androidSocketControl,
		NFHandshakeDetection: recoveryPolicy,
		NFHandshakeRecovery: recoveryPolicy,
		NFAWGAdaptiveRecovery: options.NFAWGAdaptiveRecovery,
		NFHasDetour: options.Detour != "",
		System:          options.System,
		Handler:         ep,
		UDPTimeout:      udpTimeout,
		ICMPTimeout:     C.ICMPTimeout,
		UDPMapping:      tun.NATMapping(options.UDPMapping),
		UDPFiltering:    tun.NATFiltering(options.UDPFiltering),
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: networkManager.InterfaceFinder(),
		EgressPoolOptions: tun.UDPEgressPoolOptions{
			Logger:           logger,
			InterfaceFinder:  networkManager.InterfaceFinder(),
			InterfaceMonitor: networkManager.InterfaceMonitor(),
			ExcludeInterface: options.Name,
			IsExempt: func() bool {
				return networkManager.AutoRedirectOutputMark() != 0
			},
		},
		Dialer: outboundDialer,
		ChainCounter: chainCounter,
		CreateDialer: func(interfaceName string) N.Dialer {
			return common.Must1(dialer.NewDefault(ctx, option.DialerOptions{
				AbstractDialerOptions: option.AbstractDialerOptions{
					BindInterface: interfaceName,
				},
			}))
		},
		Tag:        tag,
		Name:       options.Name,
		MTU:        options.MTU,
		Address:    options.Address,
		PrivateKey: options.PrivateKey,
		ListenPort: options.ListenPort,
		ResolvePeer: func(domain string) ([]netip.Addr, error) {
			return ep.dnsRouter.Lookup(ctx, domain, outboundDialer.(dialer.ResolveDialer).QueryOptions())
		},
		ResolvePeerFresh: func(domain string) ([]netip.Addr, error) {
			query := outboundDialer.(dialer.ResolveDialer).QueryOptions()
			query.DisableCache = true
			query.DisableOptimisticCache = true
			lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return ep.dnsRouter.Lookup(lookupCtx, domain, query)
		},
		Peers: common.Map(options.Peers, func(it option.WireGuardPeer) wireguard.PeerOptions {
			return wireguard.PeerOptions{
				Endpoint:                    M.ParseSocksaddrHostPort(it.Address, it.Port),
				PublicKey:                   it.PublicKey,
				PreSharedKey:                it.PreSharedKey,
				AllowedIPs:                  it.AllowedIPs,
				PersistentKeepaliveInterval: it.PersistentKeepaliveInterval,
				Reserved:                    it.Reserved,
			}
		}),
		Workers:                    options.Workers,
		PreallocatedBuffersPerPool: options.PreallocatedBuffersPerPool,
		DisablePauses:              options.DisablePauses,
		Amnezia:                    amnezia,
	})
	if err != nil {
		return nil, err
	}
	ep.endpoint = wgEndpoint
	return ep, nil
}

func (w *Endpoint) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		scope.Add(w.endpoint.Close)
		if w.hdHelper != "" {
			_, err := w.resolveHelper()
			return err
		}
	case adapter.StartStateStart:
		if w.nfRootRebind {
			w.nfRootNetwork = w.nfCurrentBindNetwork()
		}
		return w.endpoint.Start(false)
	case adapter.StartStateStarted:
		if w.hdHelper != "" {
			return w.endpoint.StartDetour(scope.Context())
		}
	case adapter.StartStatePostStart:
		if w.endpoint.ManagedClient() {
			w.pinChainDependencies()
		}
		err := w.endpoint.Start(true)
		if err != nil {
			return err
		}
		w.started.Store(true)
		scope.Add(func() error {
			w.bindAccess.Lock()
			w.started.Store(false)
			w.bindAccess.Unlock()
			return nil
		})
	}
	return nil
}

func (w *Endpoint) MultiplexEnabled() bool {
	return true
}

// A DNS-only refresh must not interrupt a WireGuard bind, including detours.
// Eligible native VPN endpoints handle physical refresh synchronously elsewhere.
func (w *Endpoint) shouldUpdateInterfaceBind(ctx context.Context) bool {
	if ctx.Err() != nil || !w.started.Load() {
		return false
	}
	if refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx); ok {
		return refresh.PhysicalChanged && !w.nfVPNRestart
	}
	return true
}

func (w *Endpoint) InterfaceUpdated(ctx context.Context) {
	if !w.shouldUpdateInterfaceBind(ctx) {
		return
	}
	if w.hdHelper != "" {
		// Cancel synchronously: no delayed update may cross publication.
		_ = w.endpoint.BindUpdate()
		return
	}
	go w.updateBind(ctx, false)
}

func (w *Endpoint) updateBind(ctx context.Context, recoveryOwner bool) error {
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.started.Load() {
		return net.ErrClosed
	}
	if !w.nfRootRebind {
		var err error
		if recoveryOwner {
			err = w.endpoint.BindUpdateFromRecoveryOwner(ctx)
		} else {
			err = w.endpoint.BindUpdate()
		}
		if err != nil {
			w.logger.Error(E.Cause(err, "update bind"))
			return err
		}
		return ctx.Err()
	}
	network := w.nfCurrentBindNetwork()
	if network.name == "" || network.index <= 0 {
		return tun.ErrNoRoute
	}
	if !nfRootBindNeedsReset(w.nfRootNetwork, network, w.nfRootDirty) {
		return ctx.Err()
	}
	start := time.Now()
	// Native handover owns priority while routes settle and retries run.
	w.nfRootHandover.Store(true)
	defer w.nfRootHandover.Store(false)
	w.nfRootDirty = true
	w.logger.Info("ROOT WireGuard restart: ", w.nfRootNetwork.name, " -> ", network.name)
	attempts, err := nfRetryRootBind(ctx, func() error {
		if w.nfCurrentBindNetwork() != network {
			return context.Canceled
		}
		return w.endpoint.RestartAfterInterfaceChange()
	}, nfRootBindWait)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !w.started.Load() {
		return net.ErrClosed
	}
	if err != nil {
		w.logger.Error(E.Cause(err, "ROOT WireGuard restart failed after ", attempts, " attempts"))
		return err
	}
	w.nfRootNetwork = network
	w.nfRootDirty = false
	w.logger.Info("ROOT WireGuard restart: device restarted; handshake requested; attempts=", attempts, " elapsed=", time.Since(start))
	return ctx.Err()
}

// RecoverNetwork is the synchronous native-owner entry for a future recovery
// coordinator. Invoke instead of InterfaceUpdated/RefreshAndroidNetwork, never
// in addition to them. The caller owns scheduling and instance lifetime.
// Success means local bind work completed, not a remote handshake.
func (w *Endpoint) RecoverNetwork(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.started.Load() {
		return net.ErrClosed
	}
	if refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx); ok {
		if !refresh.PhysicalChanged {
			return nil
		}
		if w.nfVPNRestart {
			return w.RefreshAndroidNetwork(ctx)
		}
	}
	return w.updateBind(ctx, true)
}

var _ adapter.NativeNetworkRecovery = (*Endpoint)(nil)

// RefreshAndroidNetwork is called synchronously by the embedded core, whose platform monitor
// has no default interface. A DNS-only refresh must not tear down the WireGuard session.
func (w *Endpoint) RefreshAndroidNetwork(ctx context.Context) error {
	refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx)
	if !ok || !w.nfVPNRestart || !refresh.PhysicalChanged {
		return nil
	}
	w.bindAccess.Lock()
	defer w.bindAccess.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !w.started.Load() {
		return net.ErrClosed
	}
	start := time.Now()
	w.logger.Info("VPN WireGuard restart: network=", refresh.NetworkID, " interface=", refresh.InterfaceName)
	attempts, err := nfRetryRootBind(ctx, w.endpoint.RestartAndroidAfterInterfaceChange, nfRootBindWait)
	if err != nil {
		return E.Cause(err, "VPN WireGuard restart after ", attempts, " attempts")
	}
	w.logger.Info("VPN WireGuard restart: device restarted; handshake requested; attempts=", attempts, " elapsed=", time.Since(start))
	return ctx.Err()
}

func (w *Endpoint) nfCurrentBindNetwork() nfRootBindNetwork {
	manager := service.FromContext[adapter.NetworkManager](w.ctx)
	if manager == nil || manager.InterfaceMonitor() == nil {
		return nfRootBindNetwork{}
	}
	iif := manager.InterfaceMonitor().DefaultInterface()
	if iif == nil {
		return nfRootBindNetwork{}
	}
	return nfRootBindNetwork{name: iif.Name, index: iif.Index}
}

func (w *Endpoint) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	return adapter.PreMatchFlow
}

func (w *Endpoint) PortAddresses() (netip.Addr, netip.Addr) {
	return w.endpoint.PortAddresses()
}

func (w *Endpoint) PortMTU() uint32 {
	return w.endpoint.PortMTU()
}

func (w *Endpoint) AttachReturn(returnPath tun.Return) error {
	return w.endpoint.AttachReturn(returnPath)
}

func (w *Endpoint) DetachReturn(returnPath tun.Return) error {
	return w.endpoint.DetachReturn(returnPath)
}

func (w *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	for _, localPrefix := range w.localAddresses {
		if destination.Addr() == localPrefix.Addr() {
			return tun.FlowVerdict{Action: tun.ActionAccept}
		}
	}
	return adapter.JudgeFlow(w.router, w.Tag(), w.Type(), network, source, destination, firstPacket)
}

func (w *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(w.ctx)
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Network = N.NetworkUDP
	metadata.Source = source
	metadata.Destination = destination
	metadata.Protocol = C.ProtocolDNS
	w.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	w.router.HijackDNSPacket(ctx, payload, writer, metadata)
}

func (w *Endpoint) WritePackets(packets [][]byte) error {
	if err := w.endpoint.EnsureTransport(w.ctx); err != nil {
		return err
	}
	return w.endpoint.WritePackets(packets)
}

func (w *Endpoint) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	for _, localPrefix := range w.localAddresses {
		if destination.Addr == localPrefix.Addr() {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				destination.Addr = netip.IPv6Loopback()
			}
			break
		}
	}
	metadata.Destination = destination
	w.logger.InfoContext(ctx, "inbound connection from ", source)
	w.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	w.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	var metadata adapter.InboundContext
	metadata.Inbound = w.Tag()
	metadata.InboundType = w.Type()
	metadata.Source = source
	metadata.Destination = destination
	for _, localPrefix := range w.localAddresses {
		if destination.Addr == localPrefix.Addr() {
			metadata.OriginDestination = destination
			if destination.Addr.Is4() {
				metadata.Destination.Addr = netip.AddrFrom4([4]uint8{127, 0, 0, 1})
			} else {
				metadata.Destination.Addr = netip.IPv6Loopback()
			}
			conn = bufio.NewNATPacketConn(bufio.NewNetPacketConn(conn), metadata.OriginDestination, metadata.Destination)
		}
	}
	w.logger.InfoContext(ctx, "inbound packet connection from ", source)
	w.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	w.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (w *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	ctx, finish, err := w.endpoint.BeginDial(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	if destination.IsDomain() {
		if w.hdHelper != "" {
			return nil, E.New("handshake detour: resolve via in-tunnel DNS first")
		}
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, w.endpoint, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return w.endpoint.DialContext(ctx, network, destination)
}

func (w *Endpoint) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	ctx, finish, err := w.endpoint.BeginDial(ctx)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	defer finish()
	if destination.IsDomain() {
		if w.hdHelper != "" {
			return nil, netip.Addr{}, E.New("handshake detour: resolve via in-tunnel DNS first")
		}
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		packetConn, destinationAddress, err := N.ListenSerial(ctx, w.endpoint, destination, destinationAddresses)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return iponly.NewPacketConn(w.logger, packetConn), destinationAddress, nil
	}
	packetConn, err := w.endpoint.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return iponly.NewPacketConn(w.logger, packetConn), destination.Addr, nil
	}
	return iponly.NewPacketConn(w.logger, packetConn), netip.Addr{}, nil
}

func (w *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Endpoint) PreferredDomain(metadata *adapter.InboundContext, domain string) bool {
	return false
}

func (w *Endpoint) PreferredAddress(metadata *adapter.InboundContext, address netip.Addr) bool {
	if !w.endpoint.TransportReady() {
		return w.endpoint.LazyPreferredAddress(address)
	}
	return w.endpoint.Lookup(address) != nil
}

func nfTakeChainCounter(ctx context.Context, options *option.DialerOptions) (*chainstats.Counter, error) {
	if options.Detour == "" || options.NFChainCounter == "" {
		return nil, nil
	}
	registry := service.PtrFromContext[chainstats.Registry](ctx)
	if registry == nil {
		return nil, E.New("missing chain counter registry")
	}
	counter := registry.Register(options.NFChainCounter)
	if counter == nil {
		return nil, E.New("invalid or excessive chain counters")
	}
	options.NFChainCounter = "" // do not also instrument DetourDialer
	return counter, nil
}

// Only direct Android ROOT or protected/bound embedded VPN with one peer.
func nfHandshakeRecoveryPolicy(peers int, disablePauses,root,vpn,binder bool) bool {
	return peers==1 && !disablePauses && (root || (vpn && binder))
}

// CanBeginNetworkRecovery is local admission, not handshake readiness.
func (w *Endpoint) CanBeginNetworkRecovery() bool {
	return w.started.Load() && w.endpoint != nil && w.endpoint.TransportReady()
}

// BeginNetworkRecovery uses the same native work as the legacy async hook or
// explicit VPN refresh. bindAccess and started protect endpoint shutdown.
func (w *Endpoint) BeginNetworkRecovery(ctx context.Context, complete func(error)) {
	go func() { complete(w.RecoverNetwork(ctx)) }()
}

var _ adapter.AsyncNativeNetworkRecovery = (*Endpoint)(nil)
