package masque

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	outboundpkg "github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/common/congestion"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/hdvpn"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func RegisterOutbound(registry *outboundpkg.Registry) {
	outboundpkg.Register[option.MASQUEOutboundOptions](registry, C.TypeMASQUE, NewOutbound)
}

type tunnelClient interface {
	N.Dialer
	Close() error
}

type Outbound struct {
	outboundpkg.Adapter
	ctx          context.Context
	dnsRouter    adapter.DNSRouter
	logger       logger.ContextLogger
	options      option.MASQUEOutboundOptions
	static       *Config
	client       tunnelClient
	startHandler func(context.Context)
	startOnce    sync.Once

	await chan struct{}
}

// Static, already-enrolled WARP profiles authenticate the server by its
// pinned ECDSA key. Preserve explicit names and all legacy enrollment defaults.
const staticCloudflareServerName = "www.microsoft.com"

func masqueServerName(options option.MASQUEOutboundOptions) string {
	if options.TLS != nil && options.TLS.ServerName != "" {
		return options.TLS.ServerName
	}
	if options.UseL4Proxy {
		return cloudflare.L4ConnectSNI
	}
	if options.Credentials != nil {
		return staticCloudflareServerName
	}
	return cloudflare.ConnectSNI
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.MASQUEOutboundOptions) (adapter.Outbound, error) {
	if err := validateLifecycle(options); err != nil {
		return nil, err
	}
	if err := validateAutoHTTP2(options); err != nil {
		return nil, err
	}
	static, err := staticConfig(options)
	if err != nil {
		return nil, err
	}
	networks := []string{N.NetworkTCP, N.NetworkUDP}
	if options.UseL4Proxy {
		networks = []string{N.NetworkTCP}
	}
	outbound := &Outbound{
		Adapter:   outboundpkg.NewAdapterWithDialerOptions(C.TypeMASQUE, tag, networks, options.DialerOptions),
		ctx:       ctx,
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		logger:    logger,
		options:   options,
		static:    static,
		await:     make(chan struct{}),
	}
	if hd := options.NFMasqueHandshake; hd != nil {
		if !hdvpn.Enabled || hd.Helper == "" || hd.Helper == tag || static == nil || !options.NFManagedClient || options.UseHTTP2 || options.AutoHTTP2 || options.Detour != "" {
			return nil, E.New("HD5 requires embedded VPN and an independent TCP helper")
		}
		outbound.Adapter = outboundpkg.NewAdapter(C.TypeMASQUE, tag, networks, []string{hd.Helper})
	}
	outbound.startHandler = func(ctx context.Context) {
		defer close(outbound.await)
		appConfig, err := outbound.loadConfig(ctx)
		if err != nil {
			logger.ErrorContext(ctx, err)
			return
		}
		privKey, err := appConfig.GetEcPrivateKey()
		if err != nil {
			logger.ErrorContext(ctx, E.New("failed to get private key: ", err))
			return
		}
		peerPubKey, err := appConfig.GetEcEndpointPublicKey()
		if err != nil {
			logger.ErrorContext(ctx, E.New("failed to get public key: ", err))
			return
		}
		cert, err := masque.GenerateCert(privKey, &privKey.PublicKey)
		if err != nil {
			logger.ErrorContext(ctx, E.New("failed to generate cert: ", err))
			return
		}
		serverName := masqueServerName(options)
		logger.InfoContext(ctx, "MASQUE TLS server name: ", serverName)
		tlsConfig, err := tls.NewMASQUEClient(ctx, logger, serverName, cert, privKey, peerPubKey, common.PtrValueOrDefault(options.TLS))
		if err != nil {
			logger.ErrorContext(ctx, E.New("failed to prepare TLS config: ", err))
			return
		}
		useHTTP2 := options.UseHTTP2 && !options.UseL4Proxy
		var endpoint net.Addr
		if options.Address != "" {
			endpointPort := options.Port
			if endpointPort == 0 {
				endpointPort = 443
			}
			endpointIP := net.ParseIP(options.Address)
			if endpointIP == nil {
				logger.ErrorContext(ctx, E.New("invalid endpoint address: ", options.Address))
				return
			}
			if useHTTP2 {
				endpoint = &net.TCPAddr{IP: endpointIP, Port: int(endpointPort)}
			} else {
				endpoint = &net.UDPAddr{IP: endpointIP, Port: int(endpointPort)}
			}
		} else {
			endpoint, err = appConfig.SelectEndpointFromConfig(useHTTP2, options.UseIPv6, 443)
			if err != nil {
				logger.ErrorContext(ctx, E.New("failed to select endpoint: ", err))
				return
			}
		}
		var udpTimeout time.Duration
		if options.UDPTimeout != 0 {
			udpTimeout = time.Duration(options.UDPTimeout)
		} else {
			udpTimeout = C.UDPTimeout
		}
		var udpKeepalivePeriod time.Duration
		if options.UDPKeepalivePeriod != 0 {
			udpKeepalivePeriod = time.Duration(options.UDPKeepalivePeriod)
		} else {
			udpKeepalivePeriod = time.Second * 30
		}
		outerDialerOptions := options.DialerOptions
		// CONNECT-IP H3 may traverse paths with a smaller outer MTU.
		// Match LX's default for this transport only; explicit udp_fragment
		// still wins in the shared dialer. Do not change H2-only or L4.
		if !options.UseL4Proxy && !useHTTP2 {
			outerDialerOptions.UDPFragmentDefault = true
		}
		outboundDialer, err := dialer.NewWithOptions(dialer.Options{
			Context:          ctx,
			Options:          outerDialerOptions,
			RemoteIsDomain:   false,
			ResolverOnDetour: true,
		})
		if err != nil {
			logger.ErrorContext(ctx, err)
			return
		}
		if sockets := hdvpn.Get(ctx,tag); sockets!=nil {
			outboundDialer = sockets
		}
		congestionControl, err := congestion.NewCongestionControl(
			options.CongestionController,
			options.CWND,
			ntp.TimeFuncFromContext(ctx),
		)
		if err != nil {
			logger.ErrorContext(ctx, err)
			return
		}
		if options.UseL4Proxy {
			outbound.client = masque.NewL4Client(logger, masque.L4ClientOptions{
				Dialer:               outboundDialer,
				TLSConfig:            tlsConfig,
				Endpoint:             endpoint,
				UDPKeepalivePeriod:   udpKeepalivePeriod,
				UDPInitialPacketSize: options.UDPInitialPacketSize,
				HandshakeTimeout:     time.Duration(options.HandshakeTimeout),
				CongestionControl:    congestionControl,
			})
			return
		}
		addresses, err := appConfig.interfacePrefixes()
		if err != nil {
			logger.ErrorContext(ctx, err)
			return
		}
		tunnelOptions := masque.TunnelOptions{
			System: options.System,
			Name:   options.Name,
			CreateDialer: func(interfaceName string) N.Dialer {
				return common.Must1(dialer.NewDefault(ctx, option.DialerOptions{
					AbstractDialerOptions: option.AbstractDialerOptions{
						BindInterface: interfaceName,
					},
				}))
			},
			Dialer:               outboundDialer,
			Address:              addresses,
			AllowedAddress:       options.AllowedIPs,
			Endpoint:             endpoint,
			TLSConfig:            tlsConfig,
			UseHTTP2:             options.UseHTTP2,
			HTTP2Fallback:        autoHTTP2Endpoint(options),
			UDPTimeout:           udpTimeout,
			UDPKeepalivePeriod:   udpKeepalivePeriod,
			UDPInitialPacketSize: options.UDPInitialPacketSize,
			ReconnectDelay:       options.ReconnectDelay.Build(),
			HandshakeTimeout:     time.Duration(options.HandshakeTimeout),
			CongestionControl:    congestionControl,
		}
		if hd := options.NFMasqueHandshake; hd != nil {
			p, ok := service.FromContext[adapter.PlatformInterface](ctx).(hdvpn.Platform)
			manager := service.FromContext[adapter.OutboundManager](ctx)
			if !ok || manager == nil {
				logger.ErrorContext(ctx, "HD5 VPN owner unavailable")
				return
			}
			tunnelOptions.Dialer = &hd5VPN{platform: p, endpoint: netip.AddrPortFrom(netip.MustParseAddr(options.Address), options.Port)}
			tunnelOptions.Handshake = &masque.HandshakeOptions{
				Helper: dialer.NewDetour(manager, hd.Helper, false), Bootstrap: &net.TCPAddr{IP: net.ParseIP(hd.H2Address), Port: int(hd.H2Port)}, Early: hd.Early, Warmup: hd.Warmup,
			}
		}
		if options.NFManagedClient {
			outbound.client, err = masque.NewManagedClient(ctx, logger, tunnelOptions,
				time.Duration(options.NFIdleSuspend), time.Duration(options.NFIdleTeardown),
				outboundpkg.ChainOwnersFromContext(ctx, tag))
			if err == nil && hdvpn.Get(ctx, tag) != nil {
				outbound.client.(*masque.ManagedClient).EnableHandshakeDiagnostics()
			}
		} else {
			outbound.client, err = masque.OpenTunnel(ctx, logger, tunnelOptions)
		}
		if err != nil {
			outbound.client = nil
			logger.ErrorContext(ctx, err)
		}
	}
	return outbound, nil
}

func (w *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateStarted && w.options.NFMasqueHandshake != nil {
		if err := w.isTunnelInitialized(scope.Context()); err != nil {
			return err
		}
		return w.client.(*masque.ManagedClient).WaitHandshake(scope.Context())
	}
	if stage != adapter.StartStatePostStart {
		return nil
	}
	w.startOnce.Do(func() {
		ctx, cancel := context.WithCancel(w.ctx)
		stop := context.AfterFunc(scope.Context(), cancel)
		scope.Add(func() error {
			stop()
			cancel()
			<-w.await
			if w.client != nil {
				return w.client.Close()
			}
			return nil
		})
		go w.startHandler(ctx)
	})
	return nil
}

// The network manager invokes this after a physical interface change.
func (w *Outbound) InterfaceUpdated(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx); ok && !refresh.PhysicalChanged {
		return
	}
	// await is closed after client publication. Never block network reset on
	// registration or startup, or attempt to restart a closed outbound.
	select {
	case <-w.await:
	default:
		return
	}
	if tunnel, ok := w.client.(interface{ ResetNetwork() }); ok {
		tunnel.ResetNetwork()
	}
}

// CanRecoverNetworkLocally checks publication only, without dialing.
// Called under the registered lifetime/mutation barrier.
func (w *Outbound) CanRecoverNetworkLocally() bool {
	select {
	case <-w.await:
	default:
		return false
	}
	if w.ctx == nil || w.ctx.Err() != nil {
		return false
	}
	_, ok := w.client.(interface{ ResetNetwork() })
	return ok
}

// RecoverNetwork resets the published local tunnel only. It never waits for
// registration or a remote CONNECT session. Unpublished or unsupported clients
// are explicit errors, not evidence of local completion.
func (w *Outbound) RecoverNetwork(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if refresh, ok := adapter.AndroidNetworkRefreshFromContext(ctx); ok && !refresh.PhysicalChanged {
		return nil
	}
	select {
	case <-w.await:
	default:
		return adapter.ErrNativeRecoveryNotReady
	}
	if w.ctx.Err() != nil {
		return w.ctx.Err()
	}
	tunnel, ok := w.client.(interface{ ResetNetwork() })
	if !ok {
		return adapter.ErrNativeRecoveryUnsupported
	}
	tunnel.ResetNetwork()
	return ctx.Err()
}

var _ adapter.NativeNetworkRecovery = (*Outbound)(nil)

func (w *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := w.isTunnelInitialized(ctx); err != nil {
		return nil, err
	}
	switch network {
	case N.NetworkTCP:
		w.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	}
	if destination.IsDomain() {
		if client, ok := w.client.(*masque.ManagedClient); ok {
			reserved, finish, err := client.BeginLookup(ctx)
			if err != nil {
				return nil, err
			}
			defer finish()
			ctx = reserved
		}
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, err
		}
		return N.DialSerial(ctx, w.client, network, destination, destinationAddresses)
	} else if !destination.Addr.IsValid() {
		return nil, E.New("invalid destination: ", destination)
	}
	return w.client.DialContext(ctx, network, destination)
}

func (w *Outbound) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	if err := w.isTunnelInitialized(ctx); err != nil {
		return nil, netip.Addr{}, err
	}
	w.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	if destination.IsDomain() {
		if client, ok := w.client.(*masque.ManagedClient); ok {
			reserved, finish, err := client.BeginLookup(ctx)
			if err != nil {
				return nil, netip.Addr{}, err
			}
			defer finish()
			ctx = reserved
		}
		destinationAddresses, err := w.dnsRouter.Lookup(ctx, destination.Fqdn, adapter.DNSQueryOptions{})
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return N.ListenSerial(ctx, w.client, destination, destinationAddresses)
	}
	packetConn, err := w.client.ListenPacket(ctx, destination)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if destination.IsIP() {
		return packetConn, destination.Addr, nil
	}
	return packetConn, netip.Addr{}, nil
}

func (w *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	packetConn, destinationAddress, err := w.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if destinationAddress.IsValid() && destination != M.SocksaddrFrom(destinationAddress, destination.Port) {
		return bufio.NewNATPacketConn(bufio.NewPacketConn(packetConn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
	}
	return packetConn, nil
}

func (w *Outbound) isTunnelInitialized(ctx context.Context) error {
	select {
	case <-w.await:
	case <-ctx.Done():
		return ctx.Err()
	}
	if w.client == nil {
		return E.New("tunnel not initialized")
	}
	return nil
}

// Static configuration is selected before consulting any profile cache or
// registration API. A failed static import must never fall back to enrollment.
func (w *Outbound) loadConfig(ctx context.Context) (*Config, error) {
	if w.static != nil {
		return w.static, nil
	}
	if w.options.Credentials != nil {
		return nil, E.New("MASQUE static credentials unavailable")
	}
	cacheFile := service.FromContext[adapter.CacheFile](ctx)
	if !w.options.Profile.Recreate && cacheFile != nil && cacheFile.StoreMASQUEConfig() {
		if saved := cacheFile.LoadMASQUEConfig(w.Tag()); saved != nil {
			var config *Config
			if err := json.Unmarshal(saved.Content, &config); err != nil {
				return nil, err
			}
			if config != nil {
				return config, nil
			}
		}
	}
	config, err := w.createConfig(ctx)
	if err != nil {
		return nil, err
	}
	if cacheFile != nil && cacheFile.StoreMASQUEConfig() {
		content, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		cacheFile.SaveMASQUEConfig(w.Tag(), &adapter.SavedBinary{
			LastUpdated: time.Now(),
			Content:     content,
			LastEtag:    "",
		})
	}
	return config, nil
}

func (w *Outbound) createConfig(ctx context.Context) (*Config, error) {
	if w.options.Credentials != nil || w.static != nil {
		return nil, E.New("MASQUE static credentials cannot be re-enrolled")
	}
	opts := make([]cloudflare.CloudflareApiOption, 0, 1)
	if w.options.Profile.Detour != "" {
		detour, ok := service.FromContext[adapter.OutboundManager](ctx).Outbound(w.options.Profile.Detour)
		if !ok {
			return nil, E.New("outbound detour not found: ", w.options.Profile.Detour)
		}
		opts = append(opts, cloudflare.WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			return detour.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}))
	}
	api := cloudflare.NewCloudflareApi(opts...)
	var profile *cloudflare.CloudflareProfile
	var err error
	if w.options.Profile.AuthToken != "" && w.options.Profile.ID != "" {
		profile, err = api.GetProfile(ctx, w.options.Profile.AuthToken, w.options.Profile.ID)
		if err != nil {
			return nil, err
		}
	} else {
		wgPrivateKey, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		profile, err = api.CreateProfile(ctx, wgPrivateKey.PublicKey().String())
		if err != nil {
			return nil, err
		}
	}
	if w.options.Profile.LicenseKey != "" && profile.Account.License != w.options.Profile.LicenseKey {
		if _, err = api.UpdateAccount(ctx, profile.Token, profile.ID, w.options.Profile.LicenseKey); err != nil {
			return nil, E.New("failed to apply license key: ", err)
		}
	}
	privateKey, publicKey, err := masque.GenerateEcKeyPair()
	if err != nil {
		return nil, E.New("failed to generate key pair: ", err)
	}
	updatedProfile, err := api.EnrollKey(ctx, profile.Token, profile.ID, cloudflare.KeyTypeMasque, cloudflare.TunTypeMasque, base64.StdEncoding.EncodeToString(publicKey))
	if err != nil {
		return nil, err
	}
	return &Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privateKey),
		EndpointV4:     updatedProfile.Config.Peers[0].Endpoint.V4[:len(updatedProfile.Config.Peers[0].Endpoint.V4)-2],
		EndpointV6:     updatedProfile.Config.Peers[0].Endpoint.V6[1 : len(updatedProfile.Config.Peers[0].Endpoint.V6)-3],
		EndpointH2V4:   cloudflare.DefaultEndpointH2V4,
		EndpointH2V6:   cloudflare.DefaultEndpointH2V6,
		EndpointPubKey: updatedProfile.Config.Peers[0].PublicKey,
		License:        updatedProfile.Account.License,
		ID:             updatedProfile.ID,
		AccessToken:    profile.Token,
		IPv4:           updatedProfile.Config.Interface.Addresses.V4,
		IPv6:           updatedProfile.Config.Interface.Addresses.V6,
	}, nil
}
