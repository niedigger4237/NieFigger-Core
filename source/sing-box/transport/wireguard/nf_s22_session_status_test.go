package wireguard

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/wireguard-go/device"
)

func TestNFS22WireGuardTransportSessionStatus(t *testing.T) {
	var missing *Endpoint
	if got := missing.NFWireGuardSessionStatus(); got != (adapter.NFWireGuardSessionStatus{Status: "transport_unavailable"}) {
		t.Fatalf("nil transport: %+v", got)
	}
	e := &Endpoint{}
	if got := e.NFWireGuardSessionStatus(); got != (adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"}) {
		t.Fatalf("unpublished transport: %+v", got)
	}
	// A synthetic local device is sufficient to test the observation contract.
	// It is not started, and no socket or peer is created.
	e.device = &device.Device{}
	e.transportReady.Store(true)
	e.stateAccess.Lock()
	got := e.NFWireGuardSessionStatus()
	e.stateAccess.Unlock()
	if got != (adapter.NFWireGuardSessionStatus{Status: "busy", TransportReady: true}) {
		t.Fatalf("busy lifecycle: %+v", got)
	}
	want := adapter.NFWireGuardSessionStatus{Status: "sampled", TransportReady: true, DeviceState: "down"}
	if got := e.NFWireGuardSessionStatus(); got != want {
		t.Fatalf("local device snapshot=%+v, want=%+v", got, want)
	}
	e.transportReady.Store(false)
	if got := e.NFWireGuardSessionStatus(); got != (adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"}) {
		t.Fatalf("retired publication: %+v", got)
	}
}
