package libbox

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type nfS22WireGuardStatusProvider struct {
	adapter.Endpoint
	status adapter.NFWireGuardSessionStatus
	calls  int
}

func (p *nfS22WireGuardStatusProvider) NFWireGuardSessionStatus() adapter.NFWireGuardSessionStatus {
	p.calls++
	return p.status
}

func TestNFS22WireGuardStatusLookup(t *testing.T) {
	var server *CommandServer
	if got := server.GetNFWireGuardSessionStatus("wg"); got == nil || got.Status != "service_unavailable" {
		t.Fatalf("missing service: %+v", got)
	}
	p := &nfS22WireGuardStatusProvider{status: adapter.NFWireGuardSessionStatus{
		Status: "partial", TransportReady: true, DeviceState: "up",
		PeerCount: 3, Established: 1, Handshaking: 1, Unknown: 1,
	}}
	calls := 0
	lookup := func(tag string) (adapter.Endpoint, bool) {
		calls++
		switch tag {
		case "wg":
			return p, true
		case "other":
			return struct{ adapter.Endpoint }{}, true
		default:
			return nil, false
		}
	}
	if got := nfWireGuardStatusByTag("", lookup); got.Status != "invalid_tag" || calls != 0 {
		t.Fatalf("empty tag: %+v, lookups=%d", got, calls)
	}
	if got := nfWireGuardStatusByTag("missing", lookup); got.Status != "endpoint_not_found" {
		t.Fatalf("missing endpoint: %+v", got)
	}
	if got := nfWireGuardStatusByTag("other", lookup); got.Status != "endpoint_unsupported" {
		t.Fatalf("unsupported endpoint: %+v", got)
	}
	want := NFWireGuardSessionStatus{Status: "partial", TransportReady: true, DeviceState: "up", PeerCount: 3, Established: 1, Handshaking: 1, Unknown: 1}
	if got := nfWireGuardStatusByTag("wg", lookup); got == nil || *got != want || calls != 3 || p.calls != 1 {
		t.Fatalf("snapshot=%+v, lookup calls=%d, provider calls=%d", got, calls, p.calls)
	}
}
