//go:build with_gvisor

package masque

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/wireguard"
	M "github.com/sagernet/sing/common/metadata"
)

// Run the actual virtual link implementations used by the two outer hops.
// No public endpoints, credentials, or live network access are needed.
func TestNFMasqueOuterStackMTUBudget(t *testing.T) {
	for _, transport := range []string{"masque", "wireguard"} {
		for _, family := range []string{"ipv4", "ipv6"} {
			sizes := []int{1200, 1252, 1253, 1312, 1440}
			if family == "ipv6" { sizes = []int{1200, 1232, 1233, 1312, 1440} }
			for _, size := range sizes {
				t.Run(fmt.Sprintf("%s/%s/%d", transport, family, size), func(t *testing.T) {
					nfTestOuterStackDatagram(t, transport, family, size)
				})
			}
		}
	}
}

func nfTestOuterStackDatagram(t *testing.T, transport, family string, size int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	left, right := "192.0.2.1/24", "192.0.2.2/24"
	if family == "ipv6" {
		left, right = "2001:db8::1/64", "2001:db8::2/64"
	}
	logger := log.NewNOPFactory().Logger()
	makeDevice := func(address string) Device {
		prefixes := []netip.Prefix{netip.MustParsePrefix(address)}
		var d Device
		var err error
		if transport == "masque" {
			d, err = NewDevice(DeviceOptions{Context: ctx, Logger: logger, MTU: connectIPMTU, Address: prefixes})
		} else {
			d, err = wireguard.NewDevice(wireguard.DeviceOptions{Context: ctx, Logger: logger, MTU: connectIPMTU, Address: prefixes})
		}
		if err != nil { t.Fatal(err) }
		t.Cleanup(func() { _ = d.Close() })
		return d
	}
	sender, receiver := makeDevice(left), makeDevice(right)
	dst := netip.MustParsePrefix(right).Addr()
	src := netip.MustParsePrefix(left).Addr()
	recv, err := receiver.ListenPacket(ctx, M.Socksaddr{Addr: dst})
	if err != nil { t.Fatal(err) }
	defer recv.Close()
	send, err := sender.ListenPacket(ctx, M.Socksaddr{Addr: dst})
	if err != nil { t.Fatal(err) }
	defer send.Close()
	target := &net.UDPAddr{IP: net.IP(dst.AsSlice()), Port: recv.LocalAddr().(*net.UDPAddr).Port}
	if err := recv.SetReadDeadline(time.Now().Add(3*time.Second)); err != nil { t.Fatal(err) }
	if err := send.SetWriteDeadline(time.Now().Add(3*time.Second)); err != nil { t.Fatal(err) }

	// UDP header (8) plus base IP header (20 or 40).
	budget := int(connectIPMTU) - 28
	if family == "ipv6" { budget = int(connectIPMTU) - 48 }
	expectedPackets := 1
	if size > budget { expectedPackets = 2 }
	payload := make([]byte, size)
	for i := range payload { payload[i] = byte(i % 251) }
	n, err := send.WriteTo(payload, target)
	if err != nil {
		// A deliberate PMTU rejection is distinguishable from a silent drop.
		// Do not assume all gVisor versions fragment oversized UDP on both IP families.
		msg := strings.ToLower(err.Error())
		if size > budget && n == 0 && (errors.Is(err, syscall.EMSGSIZE) || strings.Contains(msg, "message too long")) {
			t.Logf("oversized datagram explicitly rejected: %v", err)
			return
		}
		t.Fatalf("write %d/%d: %v", n, size, err)
	}
	if n != size { t.Fatalf("short datagram write: %d/%d", n, size) }

	// Forward only packets actually emitted by the production link endpoint.
	// A full-sized scratch buffer detects an MTU violation before truncation.
	type result struct { packets int; err error }
	pumped := make(chan result, 1)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		buf := make([]byte, 65535)
		sizes := make([]int, 1)
		count := 0
		for {
			n, err := sender.Read([][]byte{buf}, sizes, 0)
			if err != nil { pumped <- result{count, err}; return }
			if n != 1 || sizes[0] <= 0 || sizes[0] > connectIPMTU {
				pumped <- result{count, fmt.Errorf("link packet outside MTU: count=%d bytes=%d", n, sizes[0])}
				return
			}
			packet := buf[:sizes[0]]
			if err := validateIPPacket(packet); err != nil { pumped <- result{count, err}; return }
			count++
			if _, err := receiver.Write([][]byte{packet}, 0); err != nil { pumped <- result{count, err}; return }
			// A datagram fitting the MTU needs one packet; an oversized UDP
			// datagram must be fragmented into at least two IP packets.
			if count >= expectedPackets { pumped <- result{count, nil}; return }
			select { case <-stop: return; default: }
		}
	}()
	got := make([]byte, size+1)
	n, addr, err := recv.ReadFrom(got)
	if err != nil {
		select {
		case p := <-pumped:
			if p.err != nil { t.Fatal(p.err) }
		default:
		}
		t.Fatalf("accepted UDP datagram was not delivered: %v", err)
	}
	if n != size || !bytes.Equal(got[:n], payload) { t.Fatalf("reassembly mismatch: %d/%d", n, size) }
	if !net.IP(src.AsSlice()).Equal(addr.(*net.UDPAddr).IP) { t.Fatal("unexpected source") }
	select {
	case p := <-pumped:
		if p.err != nil { t.Fatal(p.err) }
		if p.packets != expectedPackets { t.Fatalf("packet count: got %d want %d", p.packets, expectedPackets) }
		t.Logf("delivered %d UDP bytes in %d IP packet(s)", size, p.packets)
	case <-ctx.Done():
		t.Fatal("packet forwarding did not finish")
	}
}
