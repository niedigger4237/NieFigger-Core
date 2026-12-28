package libbox

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

// The two providers are deliberately independent. These cases test only the
// local diagnostic contract; they do not compose, route, or establish tunnels.
func TestNFS22JointSessionDiagnostics(t *testing.T) {
	masque := &nfS21MasqueStatusProvider{}
	wg := &nfS22WireGuardStatusProvider{}
	outboundLookups, endpointLookups := 0, 0
	outbounds := func(tag string) (adapter.Outbound, bool) {
		outboundLookups++
		switch tag {
		case "local-masque":
			return masque, true
		case "local-wg":
			return wg, true
		default:
			return nil, false
		}
	}
	endpoints := func(tag string) (adapter.Endpoint, bool) {
		endpointLookups++
		if tag == "local-wg" {
			return wg, true
		}
		return nil, false
	}

	for _, tc := range []struct {
		name       string
		m          adapter.NFMasqueSessionStatus
		w          adapter.NFWireGuardSessionStatus
		wantM      NFMasqueSessionStatus
		wantW      NFWireGuardSessionStatus
	}{
		{
			name: "MASQUE published does not imply WireGuard established",
			m: adapter.NFMasqueSessionStatus{
				State: "session_published", HTTPMajor: 3, PublishedAtMillis: 123,
			},
			w: adapter.NFWireGuardSessionStatus{
				Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, None: 1,
			},
			wantM: NFMasqueSessionStatus{State: "session_published", HTTPMajor: 3, PublishedAtMillis: 123},
			wantW: NFWireGuardSessionStatus{Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, None: 1},
		},
		{
			name: "WireGuard established does not imply MASQUE published",
			m: adapter.NFMasqueSessionStatus{State: "no_session"},
			w: adapter.NFWireGuardSessionStatus{
				Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, Established: 1,
			},
			wantM: NFMasqueSessionStatus{State: "no_session"},
			wantW: NFWireGuardSessionStatus{Status: "sampled", TransportReady: true, DeviceState: "up", PeerCount: 1, Established: 1},
		},
		{
			name: "retry and partial sample remain distinct",
			m: adapter.NFMasqueSessionStatus{State: "retry_wait", RetryAtMillis: 456, ConsecutiveSetupFailures: 2},
			w: adapter.NFWireGuardSessionStatus{
				Status: "partial", TransportReady: true, DeviceState: "up", PeerCount: 1, Unknown: 1,
			},
			wantM: NFMasqueSessionStatus{State: "retry_wait", RetryAtMillis: 456, ConsecutiveSetupFailures: 2},
			wantW: NFWireGuardSessionStatus{Status: "partial", TransportReady: true, DeviceState: "up", PeerCount: 1, Unknown: 1},
		},
		{
			name: "cancelled and retired state contain no stale counts",
			m: adapter.NFMasqueSessionStatus{State: "cancelled"},
			w: adapter.NFWireGuardSessionStatus{Status: "transport_not_ready"},
			wantM: NFMasqueSessionStatus{State: "cancelled"},
			wantW: NFWireGuardSessionStatus{Status: "transport_not_ready"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			masque.status = tc.m
			wg.status = tc.w
			beforeM, beforeW := masque.calls, wg.calls
			beforeOL, beforeEL := outboundLookups, endpointLookups
			gotM := nfMasqueStatusByTag("local-masque", outbounds)
			if gotM == nil || *gotM != tc.wantM || masque.calls != beforeM+1 || wg.calls != beforeW ||
				outboundLookups != beforeOL+1 || endpointLookups != beforeEL {
				t.Fatalf("MASQUE observation=%+v calls=(%d,%d)", gotM, masque.calls, wg.calls)
			}
			gotW := nfWireGuardStatusByTag("local-wg", endpoints)
			if gotW == nil || *gotW != tc.wantW || wg.calls != beforeW+1 || masque.calls != beforeM+1 ||
				endpointLookups != beforeEL+1 || outboundLookups != beforeOL+1 {
				t.Fatalf("WireGuard observation=%+v calls=(%d,%d)", gotW, masque.calls, wg.calls)
			}
			// Returned objects are isolated copies, not mutable state handles.
			gotM.State = "changed_by_caller"
			gotW.Status = "changed_by_caller"
			if masque.status != tc.m || wg.status != tc.w {
				t.Fatal("caller changed provider state through diagnostic result")
			}
		})
	}

	beforeM, beforeW := masque.calls, wg.calls
	if got := nfMasqueStatusByTag("local-wg", outbounds); got.State != "outbound_unsupported" {
		t.Fatalf("wrong MASQUE tag: %+v", got)
	}
	if got := nfWireGuardStatusByTag("local-masque", endpoints); got.Status != "endpoint_not_found" {
		t.Fatalf("wrong WireGuard tag: %+v", got)
	}
	if masque.calls != beforeM || wg.calls != beforeW {
		t.Fatal("wrong-protocol tags must not sample the other provider")
	}
}
