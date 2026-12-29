package masque

import (
	"strings"
	"testing"

	"github.com/sagernet/quic-go/qlog"
)

func TestNFH3HandshakeTracePacketSpaces(t *testing.T) {
	trace := &h3SetupTrace{}
	r := &h3SetupRecorder{trace: trace}
	header := func(typ qlog.PacketType, pn qlog.PacketNumber) qlog.PacketHeader {
		return qlog.PacketHeader{PacketType: typ, PacketNumber: pn}
	}
	crypto := []qlog.Frame{{Frame: &qlog.CryptoFrame{Offset: 0, Length: 90}}}
	ack := []qlog.Frame{{Frame: &qlog.AckFrame{AckRanges: []qlog.AckRange{{Smallest: 7, Largest: 7}}}}}
	r.RecordEvent(qlog.PacketSent{Header: header(qlog.PacketTypeInitial, 7), Frames: crypto})
	r.RecordEvent(qlog.PacketSent{Header: header(qlog.PacketTypeHandshake, 7), Frames: crypto})
	r.RecordEvent(qlog.PacketReceived{Header: header(qlog.PacketTypeInitial, 8), Frames: ack})
	r.RecordEvent(qlog.PacketReceived{Header: header(qlog.PacketType1RTT, 8), Frames: ack})
	if trace.handshakeCryptoAckCount != 0 {
		t.Fatal("ACK from another packet number space counted")
	}
	r.RecordEvent(qlog.PacketReceived{Header: header(qlog.PacketTypeHandshake, 9), Frames: ack})
	r.RecordEvent(qlog.PacketReceived{Header: header(qlog.PacketTypeHandshake, 10), Frames: ack})
	r.RecordEvent(qlog.PacketReceived{Header: header(qlog.PacketTypeHandshake, 11), Frames: crypto})
	r.RecordEvent(qlog.PacketLost{Header: header(qlog.PacketTypeHandshake, 7)})
	r.RecordEvent(qlog.PTOCountUpdated{PTOCount: 3})
	r.RecordEvent(qlog.PTOCountUpdated{PTOCount: 0})
	if trace.initialTX != 1 || trace.initialRX != 1 || trace.handshakeTX != 1 ||
		trace.handshakeRX != 3 || trace.handshakeCryptoTX != 1 ||
		trace.handshakeCryptoRX != 1 || trace.handshakeCryptoTXBytes != 90 ||
		trace.handshakeCryptoRXBytes != 90 || trace.handshakeACKRX != 2 ||
		trace.handshakeCryptoPacketCount != 1 || trace.handshakeCryptoAckCount != 1 ||
		trace.handshakeLost != 1 || trace.ptoMax != 3 {
		t.Fatal(trace.summary("test", nil))
	}
	trace.stop()
	r.RecordEvent(qlog.PTOCountUpdated{PTOCount: 9})
	if trace.ptoMax != 3 {
		t.Fatal("stopped trace updated")
	}
	s := trace.summary("test", nil)
	for _, field := range []string{"handshake_crypto_packets_acked=1", "handshake_crypto_tracking_full=false", "pto_max=3"} {
		if !strings.Contains(s, field) { t.Fatalf("missing %s: %s", field, s) }
	}
}

func TestNFH3HandshakeTraceBoundedTracking(t *testing.T) {
	trace := &h3SetupTrace{}
	r := &h3SetupRecorder{trace: trace}
	frames := []qlog.Frame{{Frame: &qlog.CryptoFrame{Length: 10}}}
	for i := 0; i < 40; i++ {
		r.RecordEvent(qlog.PacketSent{Header: qlog.PacketHeader{PacketType: qlog.PacketTypeHandshake, PacketNumber: qlog.PacketNumber(i)}, Frames: frames})
	}
	if trace.handshakeCryptoPacketCount != 32 || !trace.handshakeCryptoTrackingFull || trace.handshakeCryptoTX != 40 {
		t.Fatal(trace.summary("test", nil))
	}
}
