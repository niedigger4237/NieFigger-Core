package masque

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	h3qlog "github.com/sagernet/quic-go/http3/qlog"
	"github.com/sagernet/quic-go/qlog"
)

func TestNFMasqueH3SetupTrace(t *testing.T) {
	base := &quic.Config{EnableDatagrams:true}
	cfg, trace := withH3SetupTrace(base)
	if base.Tracer!=nil || cfg.Tracer==nil || !cfg.EnableDatagrams { t.Fatal("trace must clone config") }
	r:=trace.AddProducer()
	r.RecordEvent(h3qlog.FrameCreated{Frame:h3qlog.Frame{Frame:h3qlog.SettingsFrame{}}})
	r.RecordEvent(qlog.PacketSent{Frames:[]qlog.Frame{{Frame:&qlog.StreamFrame{StreamID:2,Length:11}}}})
	r.RecordEvent(qlog.PacketReceived{Frames:[]qlog.Frame{{Frame:&qlog.StreamFrame{StreamID:3,Length:7}}}})
	r.RecordEvent(qlog.PacketLost{})
	r.RecordEvent(qlog.MetricsUpdated{SmoothedRTT:50*time.Millisecond})
	r.RecordEvent(h3qlog.FrameParsed{Frame:h3qlog.Frame{Frame:h3qlog.SettingsFrame{}}})
	s:=trace.summary("settings_ready",nil)
	for _, expected:=range []string{"sent=1 received=1 lost=1 srtt=50ms","settings_created=1 settings_parsed=1","client_uni_frames=1 client_uni_bytes=11 peer_uni_frames=1 peer_uni_bytes=7 peer_uni_first_id=3"} {
		if !strings.Contains(s,expected) { t.Fatalf("missing %q in %q",expected,s) }
	}
	trace.stop()
	r.RecordEvent(qlog.PacketSent{})
	if trace.summary("settings_ready",nil)!=s { t.Fatal("trace changed after stop") }
	_ = r.Close()
}

func TestNFMasqueH3SetupTraceConcurrent(t *testing.T) {
	_,trace:=withH3SetupTrace(nil)
	var wg sync.WaitGroup
	for i:=0;i<16;i++ {
		wg.Add(1)
		go func(){ defer wg.Done(); r:=trace.AddProducer(); defer r.Close(); for j:=0;j<100;j++ {r.RecordEvent(qlog.PacketSent{}); _=trace.summary("test",nil)} }()
	}
	wg.Wait()
	if !strings.Contains(trace.summary("test",nil),"sent=1600 ") {t.Fatal("lost events")}
}
