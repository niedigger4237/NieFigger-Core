package wireguard

import (
 "time"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"

	"go4.org/netipx"
)

type Endpoint struct {
	hd *detourLifecycle
	managed *clientLifecycle
	lazyAllowed atomic.Bool
	packetDevice atomic.Pointer[device.Device]
	closed bool
	buildErr error
	nfAWGTrialGenerator func(int) ([]byte, error)
	nfAWGInitialGenerator func() ([]byte, error)
	nfPeerCounterRegistry *chainstats.Registry
	nfPeerCounterReader *chainstats.Reader
	options        EndpointOptions
	reserved       [3]byte
	peers          []peerConfig
	ipcConf        string
	allowedAddress []netip.Prefix
	tunDevice      Device
	returnDevice   *returnDeviceWrapper
	device         *device.Device
	allowedIPs     *device.AllowedIPs
	egressPool     *tun.UDPEgressPool
	pause          pause.Manager
	pauseCallback  *list.Element[pause.Callback]
	stateAccess    sync.Mutex
	transportReady atomic.Bool
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
	if err := validateDetour(options); err != nil {
		return nil, err
	}
	if err := validateClient(options); err != nil {
		return nil, err
	}
	if options.NFManagedClient || options.NFHandshakeDetour != nil {
		// Explicit client-only mode. No unsolicited inbound forwarders
		// whose lifetime could extend beyond the last outbound socket.
		options.Handler = nil
	}
	if err := validateLazyBuild(options); err != nil {
		return nil, err
	}
	if err := validateWireGuardTransport(options); err != nil {
		return nil, err
	}
	trialGenerator, err := nfTrialGenerator(options)
	if err != nil {
		return nil, err
	}
	var initialGenerator func() ([]byte, error)
	if options.Amnezia != nil {
		generated, err := nfAWGI1(options.Amnezia.IP, options.Amnezia.ID, options.Amnezia.IB, options.Amnezia.I1)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(strings.TrimSpace(options.Amnezia.IP), "quic") {
			domain := strings.TrimSuffix(options.Amnezia.ID, ".")
			browser := strings.ToLower(strings.TrimSpace(options.Amnezia.IB))
			initialGenerator = func() ([]byte, error) {
				return nfQUICProfilePacket(domain, browser)
			}
			// Reject an invalid or oversized ClientHello during endpoint admission.
			if _, err := initialGenerator(); err != nil {
				return nil, err
			}
		}
		if generated != "" {
			// Keep the caller-owned options and explicit legacy CPS unchanged.
			amnezia := *options.Amnezia
			amnezia.I1 = generated
			options.Amnezia = &amnezia
		}
	}
	if options.PrivateKey == "" {
		return nil, E.New("missing private key")
	}
	privateKeyBytes, err := base64.StdEncoding.DecodeString(options.PrivateKey)
	if err != nil {
		return nil, E.Cause(err, "decode private key")
	}
	privateKey := hex.EncodeToString(privateKeyBytes)
	ipcConf := "private_key=" + privateKey
	if options.ListenPort != 0 {
		ipcConf += "\nlisten_port=" + F.ToString(options.ListenPort)
	}
	var peers []peerConfig
	reserved, err := nfValidateReserved(options)
	if err != nil {
		return nil, err
	}
	for peerIndex, rawPeer := range options.Peers {
		peer := peerConfig{
			allowedIPs: rawPeer.AllowedIPs,
			keepalive:  rawPeer.PersistentKeepaliveInterval,
		}
		if rawPeer.Endpoint.Addr.IsValid() {
			peer.endpoint = rawPeer.Endpoint.AddrPort()
		} else if rawPeer.Endpoint.IsDomain() {
			peer.destination = rawPeer.Endpoint
		}
		publicKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "decode public key for peer ", peerIndex)
		}
		peer.publicKeyHex = hex.EncodeToString(publicKeyBytes)
		if rawPeer.PreSharedKey != "" {
			preSharedKeyBytes, err := base64.StdEncoding.DecodeString(rawPeer.PreSharedKey)
			if err != nil {
				return nil, E.Cause(err, "decode pre shared key for peer ", peerIndex)
			}
			peer.preSharedKeyHex = hex.EncodeToString(preSharedKeyBytes)
		}
		if len(rawPeer.AllowedIPs) == 0 {
			return nil, E.New("missing allowed ips for peer ", peerIndex)
		}
		peers = append(peers, peer)
	}
	var allowedPrefixBuilder netipx.IPSetBuilder
	for _, peer := range options.Peers {
		for _, prefix := range peer.AllowedIPs {
			allowedPrefixBuilder.AddPrefix(prefix)
		}
	}
	allowedIPSet, err := allowedPrefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	allowedAddresses := allowedIPSet.Prefixes()
	if options.MTU == 0 {
		options.MTU = 1408
	}
	deviceOptions := DeviceOptions{
		Context:         options.Context,
		Logger:          options.Logger,
		System:          options.System,
		Handler:         options.Handler,
		UDPTimeout:      options.UDPTimeout,
		ICMPTimeout:     options.ICMPTimeout,
		UDPMapping:      options.UDPMapping,
		UDPFiltering:    options.UDPFiltering,
		UDPNATMax:       options.UDPNATMax,
		InterfaceFinder: options.InterfaceFinder,
		CreateDialer:    options.CreateDialer,
		Name:            options.Name,
		MTU:             options.MTU,
		Address:         options.Address,
		AllowedAddress:  allowedAddresses,
	}
	var tunDevice Device
	if options.NFManagedClient && !tun.WithGVisor {
		return nil, E.New("nf_managed_client requires with_gvisor")
	}
	managed := newClientLifecycle(options)
	if managed != nil {
		managed.stackOptions = deviceOptions
	} else {
		tunDevice, err = NewDevice(deviceOptions)
		if err != nil {
			return nil, E.Cause(err, "create WireGuard device")
		}
	}
	return &Endpoint{
		hd: newDetour(options),
		managed: managed,
		nfAWGInitialGenerator: initialGenerator,
		nfAWGTrialGenerator: trialGenerator,
		options:        options,
		reserved:       reserved,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
		tunDevice:      tunDevice,
		returnDevice:   &returnDeviceWrapper{Device: tunDevice},
	}, nil
}

// selectBind keeps native UDP recovery scoped to the native UDP bind.
// TCP uses the regular outbound dialer and its own reconnect lifecycle.
func (e *Endpoint) selectBind() (conn.Bind, bool, error) {
	if e.hd != nil {
		return e.hd.bind, false, nil
	}
	if isProtonStreamTransport(e.options.Transport) {
		bind, err := newProtonTCPBind(e.options.Context, e.options.Dialer, e.peers[0].endpoint, e.options.ChainCounter)
		if err == nil {
			if e.options.Logger != nil { bind.diagnostic = e.options.Logger.Debug }
			if e.options.Transport == TransportProtonStealth {
				bind.upgrade = newConfiguredProtonStealthUpgrade(e.options, bind.logDiagnostic)
                bind.upgradeTimeout = time.Duration(e.options.ProtonStealthTimeout)*time.Second
			}
		}
		return bind, false, err
	}
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, _ := udpListener.UDPListenerControl()
		return conn.NewDefaultBind(nfAndroidWireGuardSocketControl(listenerControl, e.options.AndroidSocketControl)), true, nil
	} else {
		destination := M.Socksaddr{Addr: netip.IPv4Unspecified()}
		if len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			destination = M.SocksaddrFromNetIP(e.peers[0].endpoint)
		}
		clientBind := NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, destination)
		clientBind.chainCounter = e.options.ChainCounter
		return clientBind, false, nil
	}
}

// TransportReady describes the local data plane, not an authenticated remote
// session. Numeric peers start during Start; domain peers defer to PostStart.
func (e *Endpoint) TransportReady() bool {
	return e.transportReady.Load() && (e.hd == nil || e.hd.ctx.Err() == nil)
}

func (e *Endpoint) Start(postStart bool) error {
	if e.hd != nil {
		// The helper starts at PostStart. The adapter runs StartDetour at Started.
		return nil
	}
	if e.options.NFLazyBuild {
		e.stateAccess.Lock()
		defer e.stateAccess.Unlock()
		if e.closed {
			return net.ErrClosed
		}
		if postStart {
			e.lazyAllowed.Store(true)
		}
		return nil
	}
	return e.startForStage(postStart, e.startTransport)
}

func (e *Endpoint) startForStage(postStart bool, start func() error) error {
	hasDomainPeer := common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
	if postStart != hasDomainPeer {
		return nil
	}
	if err := start(); err != nil {
		return err
	}
	e.transportReady.Store(true)
	return nil
}

func (e *Endpoint) startTransport() error {
	bind, isUDPListener, err := e.selectBind()
	if err != nil {
		return err
	}
	if isProtonStreamTransport(e.options.Transport) {
		e.options.Logger.Info("WireGuard transport: ", e.options.Transport)
	}
	// A managed userspace client has no inbound forwarders. It calls Up
	// synchronously after IPC instead of queuing a late TUN EventUp.
	if e.managed == nil && e.hd == nil {
		if err = e.tunDevice.Start(); err != nil {
			return err
		}
	}
	logger := newNFDeviceLogger(e.options.Logger, e.options.Amnezia != nil)
	wgDevice := device.NewDevice(e.nfRecoveryContext(isUDPListener), e.returnDevice, bind, logger, e.options.Workers, e.options.PreallocatedBuffersPerPool, e.options.DisablePauses)
	wgDevice.SetNieFiggerReserved(e.reserved)
	if e.nfAWGInitialGenerator != nil {
		wgDevice.SetNieFiggerAWGInitialGenerator(e.nfAWGInitialGenerator)
	}
	recoveryEnabled := e.nfRecoveryEnabled(isUDPListener)
	if recoveryEnabled && e.nfAWGTrialGenerator != nil {
		wgDevice.SetNieFiggerAWGRecovery(e.nfAWGTrialGenerator)
	} else if e.nfOwnerAWGRecoveryEnabled(bind) {
		wgDevice.SetNieFiggerAWGOwnerRecovery(e.nfAWGTrialGenerator)
	}
	wgDevice.EnableNieFiggerHandshakeDetection(e.options.NFHandshakeDetection && isUDPListener)
	if e.options.Amnezia != nil {
		// Observe session transitions before IpcSet starts any peers.
		wgDevice.SetSessionStateFunc(nfAWGSessionLogger(e.options.Logger))
	} else if _, ok := bind.(*ClientBind); ok {
		wgDevice.SetSessionStateFunc(nfClientBindSessionLogger(e.options.Logger))
	}
	e.tunDevice.SetDevice(wgDevice)
	domainPeers := make(map[device.NoisePublicKey]*peerConfig)
	for peerIndex, peer := range e.peers {
		if !peer.destination.IsDomain() {
			continue
		}
		var publicKey device.NoisePublicKey
		err = publicKey.FromHex(peer.publicKeyHex)
		if err != nil {
			wgDevice.Close()
			return E.Cause(err, "decode public key for peer ", peerIndex)
		}
		domainPeers[publicKey] = &e.peers[peerIndex]
	}
	if len(domainPeers) > 0 {
		resolve := func(lookup func(string) ([]netip.Addr, error)) device.PeerEndpointResolverFunc {
			return func(publicKey device.NoisePublicKey) ([]conn.Endpoint, error) {
				peer, found := domainPeers[publicKey]
				if !found {
					return nil, nil
				}
				addresses, lookupErr := lookup(peer.destination.Fqdn)
				if lookupErr != nil {
					return nil, lookupErr
				}
				endpoints := make([]conn.Endpoint, 0, len(addresses))
				for _, address := range addresses {
					destination := netip.AddrPortFrom(address, peer.destination.Port)
					endpoint, parseErr := bind.ParseEndpoint(destination.String())
					if parseErr != nil {
						return nil, parseErr
					}
					endpoints = append(endpoints, endpoint)
				}
				return endpoints, nil
			}
		}
		wgDevice.SetEndpointResolverFunc(resolve(e.options.ResolvePeer))
		if recoveryEnabled && e.options.ResolvePeerFresh != nil {
			wgDevice.SetNieFiggerFreshEndpointResolverFunc(resolve(e.options.ResolvePeerFresh))
		}
	}
	var ipcConf strings.Builder
	ipcConf.WriteString(e.ipcConf)
	if e.options.Amnezia != nil {
		if e.options.Amnezia.JC > 0 {
			ipcConf.WriteString("\njc=" + strconv.Itoa(e.options.Amnezia.JC))
		}
		if e.options.Amnezia.JMin > 0 {
			ipcConf.WriteString("\njmin=" + strconv.Itoa(e.options.Amnezia.JMin))
		}
		if e.options.Amnezia.JMax > 0 {
			ipcConf.WriteString("\njmax=" + strconv.Itoa(e.options.Amnezia.JMax))
		}
		if e.options.Amnezia.S1 > 0 {
			ipcConf.WriteString("\ns1=" + strconv.Itoa(e.options.Amnezia.S1))
		}
		if e.options.Amnezia.S2 > 0 {
			ipcConf.WriteString("\ns2=" + strconv.Itoa(e.options.Amnezia.S2))
		}
		if e.options.Amnezia.S3 > 0 {
			ipcConf.WriteString("\ns3=" + strconv.Itoa(e.options.Amnezia.S3))
		}
		if e.options.Amnezia.S4 > 0 {
			ipcConf.WriteString("\ns4=" + strconv.Itoa(e.options.Amnezia.S4))
		}
		if e.options.Amnezia.H1 != nil {
			ipcConf.WriteString("\nh1=" + e.options.Amnezia.H1.String())
		}
		if e.options.Amnezia.H2 != nil {
			ipcConf.WriteString("\nh2=" + e.options.Amnezia.H2.String())
		}
		if e.options.Amnezia.H3 != nil {
			ipcConf.WriteString("\nh3=" + e.options.Amnezia.H3.String())
		}
		if e.options.Amnezia.H4 != nil {
			ipcConf.WriteString("\nh4=" + e.options.Amnezia.H4.String())
		}
		if e.options.Amnezia.I1 != "" {
			ipcConf.WriteString("\ni1=" + e.options.Amnezia.I1)
		}
		if e.options.Amnezia.I2 != "" {
			ipcConf.WriteString("\ni2=" + e.options.Amnezia.I2)
		}
		if e.options.Amnezia.I3 != "" {
			ipcConf.WriteString("\ni3=" + e.options.Amnezia.I3)
		}
		if e.options.Amnezia.I4 != "" {
			ipcConf.WriteString("\ni4=" + e.options.Amnezia.I4)
		}
		if e.options.Amnezia.I5 != "" {
			ipcConf.WriteString("\ni5=" + e.options.Amnezia.I5)
		}
		if e.options.Amnezia.HeaderProtectionKey != "" {
			headerProtectionKeyBytes, err := base64.StdEncoding.DecodeString(e.options.Amnezia.HeaderProtectionKey)
			if err != nil {
				return E.Cause(err, "decode header protection key")
			}
			ipcConf.WriteString("\nheader_protection_key=" + hex.EncodeToString(headerProtectionKeyBytes))
		}
		if e.options.Amnezia.ContentPaddingAddition != nil {
			ipcConf.WriteString("\ncontent_padding_addition=" + e.options.Amnezia.ContentPaddingAddition.String())
		}
		if e.options.Amnezia.RekeyAfterTime != nil {
			ipcConf.WriteString("\nrekey_after_time=" + e.options.Amnezia.RekeyAfterTime.String())
		}
		if e.options.Amnezia.RekeyTimeout != nil {
			ipcConf.WriteString("\nrekey_timeout=" + e.options.Amnezia.RekeyTimeout.String())
		}
		if e.options.Amnezia.RejectAfterTime != nil {
			ipcConf.WriteString("\nreject_after_time=" + e.options.Amnezia.RejectAfterTime.String())
		}
		if e.options.Amnezia.KeepaliveTimeout != nil {
			ipcConf.WriteString("\nkeepalive_timeout=" + e.options.Amnezia.KeepaliveTimeout.String())
		}
		if e.options.Amnezia.MaxHandshakeAttempts != nil {
			ipcConf.WriteString("\nmax_handshake_attempts=" + e.options.Amnezia.MaxHandshakeAttempts.String())
		}
		if e.options.Amnezia.RandomTrailers {
			ipcConf.WriteString("\nrandom_trailers=true")
		}
		if e.options.Amnezia.DisableCookies {
			ipcConf.WriteString("\ndisable_cookies=true")
		}
	}
	for _, peer := range e.peers {
		ipcConf.WriteString(peer.GenerateIpcLines())
	}
	err = wgDevice.IpcSet(ipcConf.String())
	if err != nil {
		wgDevice.Close()
		if isProtonStreamTransport(e.options.Transport) {
			return E.New("setup proton stream WireGuard failed") // Never expose IPC credentials.
		}
		return E.New("setup wireguard failed") // IPC contains private keys and peer credentials.
	}
	e.device = wgDevice
	if e.hd != nil {
		wgDevice.SetNFHandshakeComplete(func() {
			if e.TransportReady() {
				e.detourEvent("REKEY")
			} else {
				e.detourEvent("WG_AUTHENTICATED")
			}
		})
		e.allowedIPs = wgDevice.AllowedIPs()
		return wgDevice.Up()
	}
	e.packetDevice.Store(wgDevice)
	// Enable destructive recovery only after successful IPC setup.
	wgDevice.EnableNieFiggerHandshakeRecovery(recoveryEnabled)
	wgDevice.EnableNieFiggerHandshakeRestart(recoveryEnabled)
	e.options.Logger.Info("WireGuard recovery: enabled=",recoveryEnabled," policy=",e.options.NFHandshakeRecovery," native_udp=",isUDPListener)
	e.nfRegisterPeerCounter(wgDevice)
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if e.hd != nil && !e.TransportReady() {
		return nil, net.ErrClosed
	}
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if e.managed != nil {
		return e.dialManaged(ctx, network, destination)
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if e.hd != nil && !e.TransportReady() {
		return nil, net.ErrClosed
	}
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	if e.managed != nil {
		return e.listenManaged(ctx, destination)
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) Close() error {
	if e.hd != nil {
		e.hd.cancel()
		e.hd.once.Do(func() {}) // join startup before disposing the Device
		defer e.detourEvent("CLOSED")
		if e.hd.bind != nil {
			e.hd.bind.shutdown()
		}
	}
	if m := e.managed; m != nil {
		m.close.Do(func() {
			e.stateAccess.Lock()
			e.closed = true
			e.lazyAllowed.Store(false)
			e.transportReady.Store(false)
			m.stopTimer()
			m.cancel()
			e.stateAccess.Unlock()
			// No new admissions. Let pending dials discard late results
			// before destroying the stack, without holding stateAccess.
			m.pending.Wait()
			e.stateAccess.Lock()
			defer e.stateAccess.Unlock()
			for s := range m.live {
				_ = s.shutdown()
				delete(m.live, s)
			}
			m.closeErr = e.destroyClientLocked()
		})
		return m.closeErr
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	e.lazyAllowed.Store(false)
	e.transportReady.Store(false)
	return e.closeTransportLocked()
}

func (e *Endpoint) closeTransportLocked() error {
	e.packetDevice.Store(nil)
	if e.pauseCallback != nil {
		e.pause.UnregisterCallback(e.pauseCallback)
		e.pauseCallback = nil
	}
	if e.egressPool != nil {
		e.egressPool.Close()
		e.egressPool = nil
	}
	e.nfUnregisterPeerCounter()
	if e.device != nil {
		e.device.EnableNieFiggerHandshakeRestart(false)
		e.device.EnableNieFiggerHandshakeRecovery(false)
		e.device.EnableNieFiggerHandshakeDetection(false)
		e.device.Down()
		e.device.Close()
		e.device = nil
		return nil
	}
	return e.tunDevice.Close()
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.hd != nil && !e.TransportReady() {
		return nil
	}
	if e.managed != nil {
		e.stateAccess.Lock()
		defer e.stateAccess.Unlock()
	}
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) BindUpdate() error {
	if e.hd != nil {
		return e.stopDetour()
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device == nil || e.clientDormantLocked() {
		return nil
	}
	return e.device.BindUpdate()
}

// BindUpdateFromRecoveryOwner is called only by S10, after its dependency
// ordering has admitted this endpoint. It uses the existing lifecycle lock.
func (e *Endpoint) BindUpdateFromRecoveryOwner(ctx context.Context) error {
	if e.hd != nil {
		return e.stopDetour()
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.device == nil {
		return net.ErrClosed
	}
	if e.clientDormantLocked() {
		return nil
	}
	return e.device.BindUpdateFromRecoveryOwner(ctx)
}

// Restart only the WireGuard device, retaining the sing-box endpoint and TUN stack.
// Down stops peers and clears keypairs/handshake state; Up opens the new sockets.
func (e *Endpoint) RestartAfterInterfaceChange() error {
	return e.restartAfterInterfaceChange(false)
}

// Embedded Android VPN additionally requests a fresh ephemeral local port.
// Explicit listen_port values and the native ROOT restart path are preserved.
func (e *Endpoint) RestartAndroidAfterInterfaceChange() error {
	return e.restartAfterInterfaceChange(e.options.ListenPort == 0 && !isProtonStreamTransport(e.options.Transport))
}

func (e *Endpoint) restartAfterInterfaceChange(rotatePort bool) error {
	if e.hd != nil {
		return e.stopDetour()
	}
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.clientDormantLocked() {
		return nil
	}
	if e.device == nil {
		return net.ErrClosed
	}
	if e.pause != nil && e.pause.IsNetworkPaused() {
		return tun.ErrNoRoute
	}
	if e.managed != nil {
		e.transportReady.Store(false)
	}
	if err := e.device.Down(); err != nil {
		// Down has transitioned the device even on a close error. Attempt Up below.
		e.options.Logger.Warn(E.Cause(err, "ROOT WireGuard down"))
	}
	if err := e.options.Context.Err(); err != nil {
		return err
	}
	if e.pause != nil && e.pause.IsNetworkPaused() {
		return tun.ErrNoRoute // NetworkWake will bring the device back up.
	}
	if rotatePort {
		if err := e.device.IpcSet("listen_port=0\n"); err != nil {
			return E.Cause(err, "reset ephemeral WireGuard listen port")
		}
		e.options.Logger.Info("VPN WireGuard restart: fresh ephemeral UDP port requested")
	}
	if err := e.device.Up(); err != nil {
		return err
	}
	if e.managed != nil {
		e.transportReady.Store(true)
	}
	// Request a fresh handshake even with persistent_keepalive disabled.
	for _, configured := range e.peers {
		var key device.NoisePublicKey
		if key.FromHex(configured.publicKeyHex) == nil {
			if peer := e.device.LookupPeer(key); peer != nil {
				peer.SendKeepalive()
			}
		}
	}
	return nil
}

func (e *Endpoint) onPauseUpdated(event int) {
	switch event {
	case pause.EventNetworkPause, pause.EventNetworkWake:
		go e.updateNetworkPause()
	}
}

func (e *Endpoint) updateNetworkPause() {
	e.stateAccess.Lock()
	defer e.stateAccess.Unlock()
	if e.device == nil || e.options.Context.Err() != nil || e.clientDormantLocked() {
		return
	}
	if e.pause.IsNetworkPaused() {
		e.device.Down()
		if e.managed != nil {
			e.transportReady.Store(false)
		}
	} else {
		err := e.device.Up()
		if e.managed != nil {
			e.transportReady.Store(err == nil)
		}
	}
}

type peerConfig struct {
	destination     M.Socksaddr
	endpoint        netip.AddrPort
	publicKeyHex    string
	preSharedKeyHex string
	allowedIPs      []netip.Prefix
	keepalive       uint16
}

func (c peerConfig) GenerateIpcLines() string {
	var ipcLines strings.Builder
	ipcLines.WriteString("\npublic_key=" + c.publicKeyHex)
	if c.endpoint.IsValid() {
		ipcLines.WriteString("\nendpoint=" + c.endpoint.String())
	}
	if c.preSharedKeyHex != "" {
		ipcLines.WriteString("\npreshared_key=" + c.preSharedKeyHex)
	}
	for _, allowedIP := range c.allowedIPs {
		ipcLines.WriteString("\nallowed_ip=" + allowedIP.String())
	}
	if c.keepalive > 0 {
		ipcLines.WriteString("\npersistent_keepalive_interval=" + F.ToString(c.keepalive))
	}
	return ipcLines.String()
}

func nfValidateReserved(options EndpointOptions) ([3]byte, error) {
	// Reserved modifies the standard WireGuard header. Do not combine it
	// with Amnezia headers or multiple peers in this experimental implementation.
	var reserved [3]byte
	for _, peer := range options.Peers {
		if len(peer.Reserved) == 0 {
			continue
		}
		if len(peer.Reserved) != 3 {
			return [3]byte{}, E.New("WireGuard reserved must contain exactly three bytes")
		}
		var value [3]byte
		copy(value[:], peer.Reserved)
		if value == ([3]byte{}) {
			continue
		}
		if options.Amnezia != nil || len(options.Peers) != 1 {
			return [3]byte{}, E.New("WireGuard reserved requires a single peer without Amnezia obfuscation")
		}
		reserved = value
	}
	return reserved, nil
}
