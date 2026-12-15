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
	case qlog.PacketReceived:
		t.received++
		t.streamFrames(e.Frames, false)
	case qlog.PacketLost:
		t.lost++
	case qlog.MetricsUpdated:
		if e.SmoothedRTT > 0 { t.rtt = e.SmoothedRTT }
	case h3qlog.FrameCreated:
		switch e.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame: t.settingsCreated++
		}
	case h3qlog.FrameParsed:
		switch e.Frame.Frame.(type) {
		case h3qlog.SettingsFrame, *h3qlog.SettingsFrame: t.settingsParsed++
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
	return fmt.Sprintf("phase=%s source=%s sent=%d received=%d lost=%d srtt=%s settings_created=%d settings_parsed=%d client_uni_frames=%d client_uni_bytes=%d peer_uni_frames=%d peer_uni_bytes=%d peer_uni_first_id=%d",
		phase,source,sent,received,lost,rtt.Round(time.Millisecond),t.settingsCreated,t.settingsParsed,t.clientUniFrames,t.clientUniBytes,t.peerUniFrames,t.peerUniBytes,first)
}
