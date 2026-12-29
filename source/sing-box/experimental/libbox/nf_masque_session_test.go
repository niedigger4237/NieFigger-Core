package libbox

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

type legacyMasque struct{ adapter.Outbound }

func (legacyMasque) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	return adapter.NFMasqueSessionStatus{State: "session_published", HTTPMajor: 2, PublishedAtMillis: 99}
}

type newMasque struct{ legacyMasque }

func (newMasque) NFMasqueSessionDiagnostics() adapter.NFMasqueSessionDiagnostics {
	return adapter.NFMasqueSessionDiagnostics{Version: 2, State: "session_published", Requested: "auto", HTTPMajor: 2,
		AutoState: "fallback", FallbackReason: "timeout", Attempts: 2}
}

func TestNFMasqueMobileDiagnostics(t *testing.T) {
	var srv *CommandServer
	if srv.GetNFMasqueSessionStatus("").State != "invalid_tag" || srv.GetNFMasqueSessionStatus("x").State != "service_unavailable" ||
		!strings.Contains(srv.GetNFMasqueSessionDiagnostics("x"), "service_unavailable") {
		t.Fatal("missing service")
	}
	calls := 0
	lookup := func(tag string) (adapter.Outbound, bool) {
		calls++
		switch tag {
		case "private-tag":
			return newMasque{}, true
		case "old":
			return legacyMasque{}, true
		default:
			return nil, false
		}
	}
	if nfMasqueStatusByTag("", lookup).State != "invalid_tag" || calls != 0 {
		t.Fatal("default lookup")
	}
	for _, tag := range []string{"private-tag", "old"} {
		if got := nfMasqueStatusByTag(tag, lookup); *got != (NFMasqueSessionStatus{State: "session_published", HTTPMajor: 2, PublishedAtMillis: 99}) {
			t.Fatal(got)
		}
	}
	if !strings.Contains(masqueDiagnosticsByTag("old", lookup), "outbound_unsupported") ||
		!strings.Contains(masqueDiagnosticsByTag("missing", lookup), "outbound_not_found") {
		t.Fatal("unsupported snapshot")
	}
	raw := masqueDiagnosticsByTag("private-tag", lookup)
	var d adapter.NFMasqueSessionDiagnostics
	if json.Unmarshal([]byte(raw), &d) != nil || d.Version != 2 || d.HTTPMajor != 2 || d.FallbackReason != "timeout" ||
		strings.Contains(raw, "private-tag") || strings.Contains(raw, "tls_ns") || calls != 5 {
		t.Fatal("invalid diagnostic payload")
	}
}
