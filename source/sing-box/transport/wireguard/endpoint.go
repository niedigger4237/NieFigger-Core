package wireguard

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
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
	nfPeerCounterRegistry *chainstats.Registry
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
	nfStateAccess  sync.Mutex
}

func NewEndpoint(options EndpointOptions) (*Endpoint, error) {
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
	// Reserved modifies the standard WireGuard header. Do not combine it
	// with Amnezia headers or multiple peers in this experimental implementation.
	var reserved [3]byte
	for _, peer := range options.Peers {
		if len(peer.Reserved) == 0 {
			continue
		}
		if len(peer.Reserved) != 3 {
			return nil, E.New("WireGuard reserved must contain exactly three bytes")
		}
		var value [3]byte
		copy(value[:], peer.Reserved)
		if value == ([3]byte{}) {
			continue
		}
		if options.Amnezia != nil || len(options.Peers) != 1 {
			return nil, E.New("WireGuard reserved requires a single peer without Amnezia obfuscation")
		}
		reserved = value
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
	tunDevice, err := NewDevice(deviceOptions)
	if err != nil {
		return nil, E.Cause(err, "create WireGuard device")
	}
	return &Endpoint{
		options:        options,
		reserved:       reserved,
		peers:          peers,
		ipcConf:        ipcConf,
		allowedAddress: allowedAddresses,
		tunDevice:      tunDevice,
		returnDevice:   &returnDeviceWrapper{Device: tunDevice},
	}, nil
}

func (e *Endpoint) Start(postStart bool) error {
	hasDomainPeer := common.Any(e.peers, func(peer peerConfig) bool {
		return peer.destination.IsDomain()
	})
	if postStart != hasDomainPeer {
		return nil
	}
	var bind conn.Bind
	udpListener, isUDPListener := common.Cast[dialer.UDPListener](e.options.Dialer)
	if isUDPListener {
		listenerControl, _ := udpListener.UDPListenerControl()
		if e.options.AndroidSocketControl != nil {
			listenerControl = control.Append(listenerControl, func(network, address string, raw syscall.RawConn) error {
				return control.Raw(raw, func(fd uintptr) error {
					return e.options.AndroidSocketControl(int(fd))
				})
			})
		}
		bind = conn.NewDefaultBind(listenerControl)
	} else {
		var (
			isConnect   bool
			connectAddr netip.AddrPort
		)
		if len(e.peers) == 1 && e.peers[0].endpoint.IsValid() {
			isConnect = true
			connectAddr = e.peers[0].endpoint
		}
		clientBind := NewClientBind(e.options.Context, e.options.Logger, e.options.Dialer, isConnect, connectAddr)
		clientBind.chainCounter = e.options.ChainCounter
		bind = clientBind
	}
	err := e.tunDevice.Start()
	if err != nil {
		return err
	}
	logger := &device.Logger{
		Verbosef: func(format string, args ...any) {
			// Promote bounded recovery transitions only. These formats carry no peer keys or addresses.
			switch format {
			case "NieFigger handshake detector: recovery candidate (at least %d retries, elapsed %d s)",
				"NieFigger handshake recovery: reopening UDP bind (dynamic port=%t, retry=%t)",
				"NieFigger handshake recovery: UDP bind reopened; awaiting authenticated response",
				"NieFigger handshake recovery: authenticated response confirmed after UDP reopen",
				"NieFigger handshake recovery: restart threshold reached; continuing UDP reopen",
				"NieFigger handshake recovery: device restarted; awaiting authenticated session",
				"NieFigger handshake recovery: authenticated session confirmed after device restart",
				"NieFigger handshake recovery: device Up repair succeeded",
				"NieFigger handshake recovery: native Up failed; deferred repair armed",
				"NieFigger handshake recovery: native retries exhausted; continuation scheduled (initial delay %d s)",
				"NieFigger handshake recovery: resuming exhausted native retry round",
				"NieFigger handshake recovery: retry budget refilled after underlay recovery":
				e.options.Logger.Info(fmt.Sprintf(format, args...))
				return
			}
			if e.options.Amnezia != nil {
				// Only promote handshake events, not routine packet/worker logs.
				// Do not include peer keys or endpoint addresses in the new messages.
				switch format {
				case "%v - Sending handshake initiation":
					e.options.Logger.Info("AWG handshake: sending initiation")
					return
				case "%v - Received handshake response":
					e.options.Logger.Info("AWG handshake: authenticated response received")
					return
				case "%s - Handshake did not complete after %d seconds, retrying (try %d)":
					e.options.Logger.Warn(fmt.Sprintf("AWG handshake: retry after %d s (attempt %d)", args[min(1, len(args)):]...))
					return
				case "%s - Handshake did not complete after %d attempts, giving up":
					e.options.Logger.Warn(fmt.Sprintf("AWG handshake: retry limit reached (%d attempts)", args[min(1, len(args)):]...))
					return
				case "%s - Retrying handshake because we stopped hearing back after %d seconds":
					e.options.Logger.Warn(fmt.Sprintf("AWG handshake: peer silent for %d s, retrying", args[min(1, len(args)):]...))
					return
				}
			}
			e.options.Logger.Debug(fmt.Sprintf(strings.ToLower(format), args...))
		},
		Errorf: func(format string, args ...any) {
			e.options.Logger.Error(fmt.Sprintf(strings.ToLower(format), args...))
		},
	}
	wgDevice := device.NewDevice(e.nfRecoveryContext(isUDPListener), e.returnDevice, bind, logger, e.options.Workers, e.options.PreallocatedBuffersPerPool, e.options.DisablePauses)
	wgDevice.SetNieFiggerReserved(e.reserved)
	if e.options.Amnezia != nil {
		// Register before IpcSet creates/starts peers. The upstream callback
		// reports session transitions; an established session is not an HTTP probe.
		wgDevice.SetSessionStateFunc(func(_ device.NoisePublicKey, state device.PeerSessionState) {
			switch state {
			case device.PeerSessionEstablished:
				e.options.Logger.Info("AWG handshake: session established")
			case device.PeerSessionExpired:
				e.options.Logger.Info("AWG handshake: session expired")
			}
		})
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
		if e.options.NFHandshakeRecovery && isUDPListener && e.options.ResolvePeerFresh != nil {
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
		return E.Cause(err, "setup wireguard: \n", ipcConf.String())
	}
	e.device = wgDevice
	// Restrict automatic recovery to direct native UDP sockets. A ClientBind
	// may be backed by a detour or a custom transport with different semantics.
	recoveryEnabled := e.options.NFHandshakeRecovery && isUDPListener
	// One privacy-safe diagnostic per endpoint initialization, not per packet.
	e.options.Logger.Info("WireGuard recovery: enabled=", recoveryEnabled, " policy=", e.options.NFHandshakeRecovery, " native_udp=", isUDPListener)
	wgDevice.EnableNieFiggerHandshakeRecovery(recoveryEnabled)
	wgDevice.EnableNieFiggerHandshakeRestart(recoveryEnabled)
	if key := e.options.NFChainPeerCounter; key != "" {
		registry := service.PtrFromContext[chainstats.Registry](e.options.Context)
		if registry != nil && registry.RegisterReader(key, func() chainstats.Bytes {
			rx, tx := wgDevice.NFChainPeerBytes()
			return chainstats.Bytes{RX: rx, TX: tx}
		}) {
			e.nfPeerCounterRegistry = registry
		} else {
			e.options.Logger.Warn("WireGuard peer statistics unavailable")
		}
	}
	e.pause = service.FromContext[pause.Manager](e.options.Context)
	if e.pause != nil {
		e.pauseCallback = e.pause.RegisterCallback(e.onPauseUpdated)
	}
	e.allowedIPs = wgDevice.AllowedIPs()
	return nil
}

func (e *Endpoint) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.DialContext(ctx, network, destination)
}

func (e *Endpoint) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if !destination.Addr.IsValid() {
		return nil, E.Cause(os.ErrInvalid, "invalid non-IP destination")
	}
	return e.tunDevice.ListenPacket(ctx, destination)
}

func (e *Endpoint) Close() error {
	if e.pauseCallback != nil {
		e.pause.UnregisterCallback(e.pauseCallback)
		e.pauseCallback = nil
	}
	// Unregister before taking the state lock: pause callbacks run under the manager lock.
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	if e.nfPeerCounterRegistry != nil {
		e.nfPeerCounterRegistry.UnregisterReader(e.options.NFChainPeerCounter)
		e.nfPeerCounterRegistry = nil
	}
	if e.egressPool != nil {
		e.egressPool.Close()
		e.egressPool = nil
	}
	if e.device != nil {
		e.device.Down()
		e.device.Close()
		e.device = nil
		return nil
	}
	return e.tunDevice.Close()
}

func (e *Endpoint) Lookup(address netip.Addr) *device.Peer {
	if e.allowedIPs == nil {
		return nil
	}
	return e.allowedIPs.LookupFromPacket(netip.Addr{}, address, nil)
}

func (e *Endpoint) BindUpdate() error {
	if e.device == nil {
		return nil
	}
	return e.device.BindUpdate()
}

// Restart only the WireGuard device, retaining the sing-box endpoint and TUN stack.
// Down stops peers and clears keypairs/handshake state; Up opens the new sockets.
func (e *Endpoint) RestartAfterInterfaceChange() error {
	return e.restartAfterInterfaceChange(false)
}

// Embedded Android VPN additionally requests a fresh ephemeral local port.
// Explicit listen_port values and the native ROOT restart path are preserved.
func (e *Endpoint) RestartAndroidAfterInterfaceChange() error {
	return e.restartAfterInterfaceChange(e.options.ListenPort == 0)
}

func (e *Endpoint) restartAfterInterfaceChange(rotatePort bool) error {
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	if e.device == nil {
		return net.ErrClosed
	}
	if e.pause != nil && e.pause.IsNetworkPaused() {
		return tun.ErrNoRoute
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
	e.nfStateAccess.Lock()
	defer e.nfStateAccess.Unlock()
	switch event {
	case pause.EventNetworkPause:
		e.device.Down()
	case pause.EventNetworkWake:
		e.device.Up()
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
