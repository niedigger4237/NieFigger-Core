package masque

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	h3qlog "github.com/sagernet/quic-go/http3/qlog"
	"github.com/sagernet/quic-go/qlog"
	"github.com/sagernet/quic-go/qlogwriter"
)

// Only aggregate setup metadata. Never encode or retain a qlog event, payload,
// header, token or connection ID. Stop counting when setup returns.
type h3SetupTrace struct {
	mu sync.Mutex
	stopped bool
	sent, received, lost uint64
	// The raw setup counters freeze at stop. A separately owned bit can
	// still observe the asynchronous local control stream after CONNECT.
	localSettings *atomic.Bool
	settingsCreated, settingsParsed uint64
	clientUniFrames, peerUniFrames uint64
	clientUniBytes, peerUniBytes int64
	peerUniFirstStream int64
	peerUniSeen bool
	rtt time.Duration
	udpObserved bool
	udpBatchEnabled bool
	udpSent, udpReceived, udpSendErrors, udpReadErrors uint64
	udpSentBytes, udpReceivedBytes uint64
	rx1RTT, tx1RTT, rxACK1RTT, handshakeDone uint64
	settingsStreamID int64
	settingsStreamKnown bool
	settingsPackets [32]qlog.PacketNumber
	settingsPacketCount int
	settingsPacketAcked bool
	initialTX, initialRX, handshakeTX, handshakeRX uint64
	handshakeCryptoTX, handshakeCryptoRX uint64
	handshakeCryptoTXBytes, handshakeCryptoRXBytes int64
	handshakeACKRX, handshakeLost uint64
	handshakeCryptoPackets [32]qlog.PacketNumber
	handshakeCryptoAcked [32]bool
	handshakeCryptoPacketCount, handshakeCryptoAckCount int
	handshakeCryptoTrackingFull bool
	ptoMax uint32
}

func withH3SetupTrace(cfg *quic.Config) (*quic.Config, *h3SetupTrace) {
	if cfg == nil { cfg = &quic.Config{} }
	copy := cfg.Clone()
	// Do not replace an explicitly configured tracer.
	if copy.Tracer != nil { return copy, nil }
	trace := &h3SetupTrace{localSettings: new(atomic.Bool)}
	copy.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace { return trace }
	return copy, trace
}

func (t *h3SetupTrace) AddProducer() qlogwriter.Recorder { return &h3SetupRecorder{trace:t} }
func (t *h3SetupTrace) SupportsSchemas(schema string) bool {
	return schema == qlog.EventSchema || schema == h3qlog.EventSchema
}
func (t *h3SetupTrace) stop() { t.mu.Lock(); t.stopped = true; t.mu.Unlock() }

type h3SetupRecorder struct { trace *h3SetupTrace }
func (r *h3SetupRecorder) Close() error { return nil }
func (r *h3SetupRecorder) RecordEvent(ev qlogwriter.Event) {
	t := r.trace
	if f, ok := ev.(h3qlog.FrameCreated); ok && t.localSettings != nil {
		switch f.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame:
			t.localSettings.Store(true)
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped { return }
	switch e := ev.(type) {
	case qlog.PacketSent:
		t.sent++
		t.streamFrames(e.Frames, true)
		switch e.Header.PacketType {
		case qlog.PacketTypeInitial:
			t.initialTX++
		case qlog.PacketTypeHandshake:
			t.handshakeTX++
			t.noteHandshakeCrypto(e.Frames, true, e.Header.PacketNumber)
		}
		if e.Header.PacketType == qlog.PacketType1RTT {
			t.tx1RTT++
			t.noteSettingsPacket(e)
		}
	case qlog.PacketReceived:
		t.received++
		t.streamFrames(e.Frames, false)
		switch e.Header.PacketType {
		case qlog.PacketTypeInitial:
			t.initialRX++
		case qlog.PacketTypeHandshake:
			t.handshakeRX++
			t.noteHandshakeCrypto(e.Frames, false, e.Header.PacketNumber)
		}
		if e.Header.PacketType == qlog.PacketType1RTT {
			t.rx1RTT++
			t.notePeerACK(e.Frames)
		}
	case qlog.PacketLost:
		t.lost++
		if e.Header.PacketType == qlog.PacketTypeHandshake { t.handshakeLost++ }
	case qlog.PTOCountUpdated:
		if e.PTOCount > t.ptoMax { t.ptoMax = e.PTOCount }
	case qlog.MetricsUpdated:
		if e.SmoothedRTT > 0 { t.rtt = e.SmoothedRTT }
	case h3qlog.FrameCreated:
		switch e.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame:
			t.settingsCreated++
			t.settingsStreamID = int64(e.StreamID)
			t.settingsStreamKnown = true
		}
	case h3qlog.FrameParsed:
		switch e.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame: t.settingsParsed++
		}
	}
}

// Only Handshake-space ACKs may acknowledge Handshake-space CRYPTO packets.
// This is aggregate packet delivery evidence, not proof of TLS Finished
// processing. Retransmitted CRYPTO can appear in multiple packet numbers.
func (t *h3SetupTrace) noteHandshakeCrypto(frames []qlog.Frame, outbound bool, pn qlog.PacketNumber) {
	hasCrypto := false
	for _, frame := range frames {
		switch f := frame.Frame.(type) {
		case *qlog.CryptoFrame:
			if f == nil || f.Length <= 0 { continue }
			hasCrypto = true
			if outbound {
				t.handshakeCryptoTX++
				t.handshakeCryptoTXBytes += f.Length
			} else {
				t.handshakeCryptoRX++
				t.handshakeCryptoRXBytes += f.Length
			}
		case *qlog.AckFrame:
			if outbound || f == nil || len(f.AckRanges) == 0 { continue }
			t.handshakeACKRX++
			for i := 0; i < t.handshakeCryptoPacketCount; i++ {
				if !t.handshakeCryptoAcked[i] && f.AcksPacket(t.handshakeCryptoPackets[i]) {
					t.handshakeCryptoAcked[i] = true
					t.handshakeCryptoAckCount++
				}
			}
		}
	}
	if !outbound || !hasCrypto { return }
	for i := 0; i < t.handshakeCryptoPacketCount; i++ {
		if t.handshakeCryptoPackets[i] == pn { return }
	}
	if t.handshakeCryptoPacketCount == len(t.handshakeCryptoPackets) {
		t.handshakeCryptoTrackingFull = true
		return
	}
	t.handshakeCryptoPackets[t.handshakeCryptoPacketCount] = pn
	t.handshakeCryptoPacketCount++
}

// Match only application packet-number space. An ACK for a packet containing
// a SETTINGS-stream fragment is evidence of receipt of that packet, not proof
// that the peer parsed the complete SETTINGS frame.
func (t *h3SetupTrace) noteSettingsPacket(e qlog.PacketSent) {
	if !t.settingsStreamKnown || t.settingsPacketCount == len(t.settingsPackets) { return }
	for _, frame := range e.Frames {
		f, ok := frame.Frame.(*qlog.StreamFrame)
		if !ok || f == nil || int64(f.StreamID)!=t.settingsStreamID || f.Length<=0 { continue }
		t.settingsPackets[t.settingsPacketCount] = e.Header.PacketNumber
		t.settingsPacketCount++
		return
	}
}

func (t *h3SetupTrace) notePeerACK(frames []qlog.Frame) {
	for _, frame := range frames {
		switch f := frame.Frame.(type) {
		case *qlog.AckFrame:
			if f == nil || len(f.AckRanges)==0 { continue }
			t.rxACK1RTT++
			for i:=0;i<t.settingsPacketCount;i++ {
				if f.AcksPacket(t.settingsPackets[i]) { t.settingsPacketAcked = true }
			}
		case *qlog.HandshakeDoneFrame:
			t.handshakeDone++
		}
	}
}

func (t *h3SetupTrace) streamFrames(frames []qlog.Frame, outbound bool) {
	for _, frame := range frames {
		f, ok := frame.Frame.(*qlog.StreamFrame)
		if !ok || f == nil { continue }
		id := int64(f.StreamID)
		// QUIC client-initiated unidirectional IDs: 2 mod 4;
		// server-initiated unidirectional IDs: 3 mod 4.
		if outbound && id&3 == 2 {
			t.clientUniFrames++
			t.clientUniBytes += f.Length
		} else if !outbound && id&3 == 3 {
			t.peerUniFrames++
			t.peerUniBytes += f.Length
			if !t.peerUniSeen { t.peerUniSeen = true; t.peerUniFirstStream = id }
		}
	}
}

func (t *h3SetupTrace) summary(phase string, conn *quic.Conn) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	sent, received, lost, rtt := t.sent, t.received, t.lost, t.rtt
	source := "qlog"
	if conn != nil {
		stats := conn.ConnectionStats()
		sent, received, lost, rtt = stats.PacketsSent, stats.PacketsReceived, stats.PacketsLost, stats.SmoothedRTT
		source = "connection_stats"
	}
	first := int64(-1)
	if t.peerUniSeen { first = t.peerUniFirstStream }
	return fmt.Sprintf("phase=%s source=%s sent=%d received=%d lost=%d srtt=%s settings_created=%d settings_parsed=%d client_uni_frames=%d client_uni_bytes=%d peer_uni_frames=%d peer_uni_bytes=%d peer_uni_first_id=%d udp_observed=%t udp_tx=%d udp_rx=%d udp_tx_bytes=%d udp_rx_bytes=%d udp_tx_errors=%d udp_rx_errors=%d tx_1rtt=%d rx_1rtt=%d rx_ack_1rtt=%d handshake_done=%d settings_packets_tracked=%d settings_packet_acked=%t udp_batch_enabled=%t initial_tx=%d initial_rx=%d handshake_tx=%d handshake_rx=%d handshake_crypto_tx=%d handshake_crypto_rx=%d handshake_crypto_tx_bytes=%d handshake_crypto_rx_bytes=%d handshake_ack_rx=%d handshake_lost=%d handshake_crypto_packets_tracked=%d handshake_crypto_packets_acked=%d handshake_crypto_tracking_full=%t pto_max=%d",
		phase,source,sent,received,lost,rtt.Round(time.Millisecond),t.settingsCreated,t.settingsParsed,t.clientUniFrames,t.clientUniBytes,t.peerUniFrames,t.peerUniBytes,first,t.udpObserved,t.udpSent,t.udpReceived,t.udpSentBytes,t.udpReceivedBytes,t.udpSendErrors,t.udpReadErrors,t.tx1RTT,t.rx1RTT,t.rxACK1RTT,t.handshakeDone,t.settingsPacketCount,t.settingsPacketAcked,t.udpBatchEnabled,t.initialTX,t.initialRX,t.handshakeTX,t.handshakeRX,t.handshakeCryptoTX,t.handshakeCryptoRX,t.handshakeCryptoTXBytes,t.handshakeCryptoRXBytes,t.handshakeACKRX,t.handshakeLost,t.handshakeCryptoPacketCount,t.handshakeCryptoAckCount,t.handshakeCryptoTrackingFull,t.ptoMax)
}
