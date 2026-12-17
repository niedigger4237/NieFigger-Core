package masque

import (
	"strings"
	"net"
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

func TestNFMasqueH3SettingsPacketACK(t *testing.T) {
	_,trace:=withH3SetupTrace(nil)
	r:=trace.AddProducer()
	defer r.Close()
	r.RecordEvent(h3qlog.FrameCreated{StreamID:2,Frame:h3qlog.Frame{Frame:h3qlog.SettingsFrame{}}})
	r.RecordEvent(qlog.PacketSent{Header:qlog.PacketHeader{PacketType:qlog.PacketType1RTT,PacketNumber:7},Frames:[]qlog.Frame{{Frame:&qlog.StreamFrame{StreamID:2,Length:13}}}})
	ack:=[]qlog.Frame{{Frame:&qlog.AckFrame{AckRanges:[]qlog.AckRange{{Smallest:7,Largest:7}}}}}
	r.RecordEvent(qlog.PacketReceived{Header:qlog.PacketHeader{PacketType:qlog.PacketTypeHandshake},Frames:ack})
	if !strings.Contains(trace.summary("test",nil),"settings_packet_acked=false") {t.Fatal("wrong packet-number space")}
	r.RecordEvent(qlog.PacketReceived{Header:qlog.PacketHeader{PacketType:qlog.PacketType1RTT},Frames:ack})
	s:=trace.summary("test",nil)
	for _,expected:=range []string{"tx_1rtt=1 rx_1rtt=1 rx_ack_1rtt=1","settings_packets_tracked=1 settings_packet_acked=true"} {
		if !strings.Contains(s,expected){t.Fatalf("missing %s: %s",expected,s)}
	}
}

func TestNFMasqueH3UDPObservation(t *testing.T) {
	left,err:=net.ListenPacket("udp4","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer left.Close()
	right,err:=net.ListenPacket("udp4","127.0.0.1:0")
	if err!=nil{t.Fatal(err)}
	defer right.Close()
	_,trace:=withH3SetupTrace(nil)
	// Deliberately hide syscall.Conn, like sing's UnbindPacketConn.
	c:=trace.observeUDP(struct{net.PacketConn}{left})
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _,err=c.WriteTo([]byte{1,2,3},right.LocalAddr());err!=nil{t.Fatal(err)}
	if _,err=right.WriteTo([]byte{4,5},left.LocalAddr());err!=nil{t.Fatal(err)}
	buf:=make([]byte,32)
	if n,_,err:=c.ReadFrom(buf);err!=nil||n!=2{t.Fatalf("read %d %v",n,err)}
	_ = c.SetReadDeadline(time.Now().Add(-time.Second))
	if _,_,err:=c.ReadFrom(buf);err==nil{t.Fatal("expected read timeout")}
	s:=trace.summary("test",nil)
	if !strings.Contains(s,"udp_observed=true udp_tx=1 udp_rx=1 udp_tx_bytes=3 udp_rx_bytes=2 udp_tx_errors=0 udp_rx_errors=1"){t.Fatal(s)}
	trace.stop()
	if trace.observeUDP(left)!=left {t.Fatal("must preserve syscall-capable path")}
}
