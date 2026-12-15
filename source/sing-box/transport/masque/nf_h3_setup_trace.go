package masque

import (
	"context"
	"fmt"
	"sync"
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
}

func withH3SetupTrace(cfg *quic.Config) (*quic.Config, *h3SetupTrace) {
	if cfg == nil { cfg = &quic.Config{} }
	copy := cfg.Clone()
	// Do not replace an explicitly configured tracer.
	if copy.Tracer != nil { return copy, nil }
	trace := &h3SetupTrace{}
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
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped { return }
	switch e := ev.(type) {
	case qlog.PacketSent:
		t.sent++
		t.streamFrames(e.Frames, true)
		if e.Header.PacketType == qlog.PacketType1RTT {
			t.tx1RTT++
			t.noteSettingsPacket(e)
		}
	case qlog.PacketReceived:
		t.received++
		t.streamFrames(e.Frames, false)
		if e.Header.PacketType == qlog.PacketType1RTT {
			t.rx1RTT++
			t.notePeerACK(e.Frames)
		}
	case qlog.PacketLost:
		t.lost++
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
	return fmt.Sprintf("phase=%s source=%s sent=%d received=%d lost=%d srtt=%s settings_created=%d settings_parsed=%d client_uni_frames=%d client_uni_bytes=%d peer_uni_frames=%d peer_uni_bytes=%d peer_uni_first_id=%d udp_observed=%t udp_tx=%d udp_rx=%d udp_tx_bytes=%d udp_rx_bytes=%d udp_tx_errors=%d udp_rx_errors=%d tx_1rtt=%d rx_1rtt=%d rx_ack_1rtt=%d handshake_done=%d settings_packets_tracked=%d settings_packet_acked=%t udp_batch_enabled=%t",
		phase,source,sent,received,lost,rtt.Round(time.Millisecond),t.settingsCreated,t.settingsParsed,t.clientUniFrames,t.clientUniBytes,t.peerUniFrames,t.peerUniBytes,first,t.udpObserved,t.udpSent,t.udpReceived,t.udpSentBytes,t.udpReceivedBytes,t.udpSendErrors,t.udpReadErrors,t.tx1RTT,t.rx1RTT,t.rxACK1RTT,t.handshakeDone,t.settingsPacketCount,t.settingsPacketAcked,t.udpBatchEnabled)
}
