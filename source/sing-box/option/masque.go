package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

// NFMasqueHandshake is independent of the WireGuard endpoint extension.
type NFMasqueHandshake struct {
	Helper    string `json:"helper"`
	H2Address string `json:"h2_address"`
	H2Port    uint16 `json:"h2_port"`
	Warmup    bool   `json:"warmup,omitempty"`
	Early     bool   `json:"early,omitempty"`
}

type MASQUEOutboundOptions struct {
	NFMasqueHandshake *NFMasqueHandshake `json:"nf_masque_handshake_detour,omitempty"`
	DialerOptions
	NFManagedClient      bool                             `json:"nf_managed_client,omitempty"`
	NFIdleSuspend        badoption.Duration               `json:"nf_idle_suspend,omitempty"`
	NFIdleTeardown       badoption.Duration               `json:"nf_idle_teardown,omitempty"`
	System               bool                             `json:"system,omitempty"`
	Name                 string                           `json:"name,omitempty"`
	AllowedIPs           badoption.Listable[netip.Prefix] `json:"allowed_ips,omitempty"`
	UseHTTP2             bool                             `json:"use_http2,omitempty"`
	AutoHTTP2            bool                             `json:"auto_http2,omitempty"`
	HTTP2Address         string                           `json:"http2_address,omitempty"`
	HTTP2Port            uint16                           `json:"http2_port,omitempty"`
	UseL4Proxy           bool                             `json:"use_l4_proxy,omitempty"`
	UseIPv6              bool                             `json:"use_ipv6,omitempty"`
	Profile              CloudflareProfile                `json:"profile,omitempty"`
	Credentials          *MASQUEStaticCredentials         `json:"credentials,omitempty"`
	Address              string                           `json:"address,omitempty"`
	Port                 uint16                           `json:"port,omitempty"`
	UDPTimeout           badoption.Duration               `json:"udp_timeout,omitempty"`
	UDPKeepalivePeriod   badoption.Duration               `json:"udp_keepalive_period,omitempty"`
	UDPInitialPacketSize uint16                           `json:"udp_initial_packet_size,omitempty"`
	ReconnectDelay       badoption.Duration               `json:"reconnect_delay,omitempty"`
	HandshakeTimeout     badoption.Duration               `json:"handshake_timeout,omitempty"`
	CongestionController string                           `json:"congestion_controller,omitempty"`
	CWND                 int                              `json:"cwnd,omitempty"`
	MASQUEOutboundTLSOptionsContainer
}

// MASQUEStaticCredentials contains already-enrolled keys, not API credentials.
type MASQUEStaticCredentials struct {
	PrivateKey string `json:"private_key"` // SEC1 DER, standard Base64
	PublicKey  string `json:"public_key"`  // SPKI DER, standard Base64
	IPv4       string `json:"ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
}

type MASQUEOutboundTLSOptions struct {
	ServerName            string                              `json:"server_name,omitempty"`
	Insecure              bool                                `json:"insecure,omitempty"`
	CipherSuites          badoption.Listable[string]          `json:"cipher_suites,omitempty"`
	CurvePreferences      badoption.Listable[CurvePreference] `json:"curve_preferences,omitempty"`
	Fragment              bool                                `json:"fragment,omitempty"`
	FragmentFallbackDelay badoption.Duration                  `json:"fragment_fallback_delay,omitempty"`
	RecordFragment        bool                                `json:"record_fragment,omitempty"`
	KernelTx              bool                                `json:"kernel_tx,omitempty"`
	KernelRx              bool                                `json:"kernel_rx,omitempty"`
}

type MASQUEOutboundTLSOptionsContainer struct {
	TLS *MASQUEOutboundTLSOptions `json:"tls,omitempty"`
}

// NFHandshakeCompatible excludes registration, transport fallback and nested detours.
func (o MASQUEOutboundOptions) NFHandshakeCompatible() bool {
	return o.NFMasqueHandshake == nil && o.Detour == "" && !o.AutoHTTP2 && !o.UseL4Proxy && !o.System &&
		!o.UseIPv6 && o.Credentials != nil && o.Credentials.IPv4 != "" && (o.TLS == nil || !o.TLS.Insecure)
}
