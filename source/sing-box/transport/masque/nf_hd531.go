package masque

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

// Keep only scalar transport limits from the live peer. Never serialize a
// qlog event: it can carry tokens, addresses, CIDs and frame contents.
type hd5Peer struct {
	disabled, preferred bool
	cid                 uint64
	udp, dgram, idle    int64
}

type hd5Params struct{ peer atomic.Pointer[hd5Peer] }

func (p *hd5Params) tracer(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return p }
func (p *hd5Params) SupportsSchemas(schema string) bool                               { return schema == qlog.EventSchema }
func (p *hd5Params) AddProducer() qlogwriter.Recorder                                 { return p }
func (*hd5Params) Close() error                                                       { return nil }
func (p *hd5Params) RecordEvent(ev qlogwriter.Event) {
	v, ok := ev.(qlog.ParametersSet)
	if !ok || v.Restore || v.Initiator != qlog.InitiatorRemote {
		return
	}
	p.peer.Store(&hd5Peer{
		disabled:  v.DisableActiveMigration,
		preferred: v.PreferredAddress != nil,
		cid:       v.ActiveConnectionIDLimit,
		udp:       max(0, int64(v.MaxUDPPayloadSize)),
		dgram:     max(0, int64(v.MaxDatagramFrameSize)),
		idle:      max(0, v.MaxIdleTimeout.Milliseconds()),
	})
}

func (p *hd5Params) summary(state quic.ConnectionState) string {
	flag, preferred := "UNKNOWN", "UNKNOWN"
	var peer hd5Peer
	if v := p.peer.Load(); v != nil {
		peer = *v
		flag = strconv.FormatBool(peer.disabled)
		preferred = strconv.FormatBool(peer.preferred)
	}
	return fmt.Sprintf(" disable_active_migration=%s cid_limit=%d max_udp=%d max_dgram=%d idle_ms=%d version=%d datagrams=%t preferred_address=%s",
		flag, peer.cid, peer.udp, peer.dgram, peer.idle, uint32(state.Version), state.SupportsDatagrams.Local && state.SupportsDatagrams.Remote, preferred)
}

// v0.61.0-sing-box-mod.15 returns two unexported errors.New values
// before transport.init. Do not surface the text of any error.
func hd5AddReason(err error) string {
	if err == nil {
		return "OK"
	}
	switch err.Error() {
	case "server disabled connection migration":
		return "PEER_MIGRATION_DISABLED"
	case "server cannot initiate connection migration":
		return "ADD_PATH_ROLE"
	}
	switch {
	case errors.Is(err, net.ErrClosed), errors.Is(err, os.ErrClosed):
		return "ADD_PATH_CLOSED"
	case errors.Is(err, context.Canceled):
		return "ADD_PATH_CANCELLED"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded):
		return "ADD_PATH_TIMEOUT"
	case errors.Is(err, os.ErrPermission):
		return "ADD_PATH_DENIED"
	default:
		return "ADD_PATH_INIT"
	}
}

// Android supplies an opaque per-VPN epoch. A zero epoch means the pinned
// physical network is no longer eligible. Host loopback has no VPN owner.
type hd5Network interface{ HandshakeNetworkGeneration() int64 }

func hd5Watch(d any) func() string {
	n, ok := d.(hd5Network)
	if !ok {
		return func() string { return "HOST" }
	}
	first := n.HandshakeNetworkGeneration()
	return func() string {
		if first <= 0 || n.HandshakeNetworkGeneration() != first {
			return "CHANGED"
		}
		return "STABLE"
	}
}

// Check a connected UDP endpoint and descriptor without sending a packet.
// Only used before starting the direct QUIC transport.
func hd5Socket(c net.Conn, peer netip.AddrPort) string {
	if err := c.SetDeadline(time.Time{}); err != nil {
		return "CLOSED"
	}
	local, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || local.Port <= 0 || local.IP.To4() == nil || local.IP.IsUnspecified() {
		return "UNBOUND"
	}
	addr, ok := c.RemoteAddr().(*net.UDPAddr)
	if !ok || addr == nil || addr.AddrPort().Addr().Unmap() != peer.Addr() || addr.Port != int(peer.Port()) {
		return "WRONG_PEER"
	}
	return "CONNECTED"
}
