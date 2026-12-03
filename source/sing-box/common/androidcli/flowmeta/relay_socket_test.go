package flowmeta

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

// A host loopback stress test of the metadata codec and relay table. This
// does not execute Android HEV, lwIP, eBPF, or the sing-box router.
func TestRelayLoopbackChurn(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil { t.Fatal(err) }
	defer server.Close()
	table := NewRelayTable(128, time.Minute)
	fdCount := func() int {
		entries, err := os.ReadDir("/proc/self/fd")
		if err != nil { return -1 }
		return len(entries)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fdsBefore := fdCount()
	header := Header{Source: netip.MustParseAddrPort("10.0.0.2:5000"), Destination: netip.MustParseAddrPort("192.0.2.10:53"), UDP: true, UID: 10001}
	for n := 0; n < 512; n++ {
		func() {
			client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
			if err != nil { t.Fatal(err) }
			defer client.Close()
			deadline := time.Now().Add(2*time.Second)
			if err := client.SetDeadline(deadline); err != nil { t.Fatal(err) }
			if err := server.SetDeadline(deadline); err != nil { t.Fatal(err) }
			wire, err := header.Marshal(testToken)
			if err != nil { t.Fatal(err) }
			if _, err := client.Write(append(wire, 42)); err != nil { t.Fatal(err) }
			var buffer [128]byte
			size, relay, err := server.ReadFromUDPAddrPort(buffer[:])
			if err != nil { t.Fatal(err) }
			got, offset, err := Parse(buffer[:size], testToken, true)
			if err != nil || got != header || size-offset != 1 || buffer[offset] != 42 {
				t.Fatalf("request roundtrip: %v %v", got, err)
			}
			session := table.Get(relay, got.Source, got.UID, time.Now())
			if session == nil || !table.Valid(session, time.Now()) { t.Fatal("missing relay session") }
			reply, err := got.Reverse(got.Destination).Marshal(testToken)
			if err != nil { t.Fatal(err) }
			if _, err := server.WriteToUDPAddrPort(append(reply, 43), relay); err != nil { t.Fatal(err) }
			size, err = client.Read(buffer[:])
			if err != nil { t.Fatal(err) }
			got, offset, err = Parse(buffer[:size], testToken, true)
			if err != nil || got.Source != header.Destination || got.Destination != header.Source || size-offset != 1 || buffer[offset] != 43 {
				t.Fatalf("response roundtrip: %v %v", got, err)
			}
		}()
	}
	table.Clear()
	runtime.GC()
	runtime.ReadMemStats(&after)
	fdsAfter := fdCount()
	t.Logf("512 loopback sessions: open fds %d -> %d; live Go heap %d -> %d bytes", fdsBefore, fdsAfter, before.HeapAlloc, after.HeapAlloc)
	if fdsBefore >= 0 && fdsAfter > fdsBefore+3 { t.Fatal("possible socket descriptor leak") }
}
