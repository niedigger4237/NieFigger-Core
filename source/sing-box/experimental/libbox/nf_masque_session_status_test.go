package libbox

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
)

// Embedding an intentionally nil adapter.Outbound ensures that this fixture
// cannot accidentally dial, start, or query any base outbound method.
type nfS21MasqueStatusProvider struct {
	adapter.Outbound
	status adapter.NFMasqueSessionStatus
	calls  int
}

func (p *nfS21MasqueStatusProvider) NFMasqueSessionStatus() adapter.NFMasqueSessionStatus {
	p.calls++
	return p.status
}

func TestNFS21MasqueStatusLookup(t *testing.T) {
	provider := &nfS21MasqueStatusProvider{status: adapter.NFMasqueSessionStatus{
		State: "session_published", HTTPMajor: 3, PublishedAtMillis: 123,
	}}
	lookups := 0
	lookup := func(tag string) (adapter.Outbound, bool) {
		lookups++
		switch tag {
		case "local-masque":
			return provider, true
		case "not-masque":
			return struct{ adapter.Outbound }{}, true
		default:
			return nil, false
		}
	}

	if got := nfMasqueStatusByTag("", lookup); got.State != "invalid_tag" || lookups != 0 {
		t.Fatalf("empty tag should not cause lookup: %+v, lookups=%d", got, lookups)
	}
	if got := nfMasqueStatusByTag("missing", lookup); got.State != "outbound_not_found" {
		t.Fatalf("missing outbound: %+v", got)
	}
	if got := nfMasqueStatusByTag("not-masque", lookup); got.State != "outbound_unsupported" {
		t.Fatalf("unsupported outbound: %+v", got)
	}
	got := nfMasqueStatusByTag("local-masque", lookup)
	want := NFMasqueSessionStatus{State: "session_published", HTTPMajor: 3, PublishedAtMillis: 123}
	if got == nil || *got != want || provider.calls != 1 || lookups != 3 {
		t.Fatalf("snapshot=%+v, provider calls=%d, lookups=%d", got, provider.calls, lookups)
	}

	provider.status = adapter.NFMasqueSessionStatus{State: "retry_wait", RetryAtMillis: 456, ConsecutiveSetupFailures: 2}
	got = nfMasqueStatusByTag("local-masque", lookup)
	want = NFMasqueSessionStatus{State: "retry_wait", RetryAtMillis: 456, ConsecutiveSetupFailures: 2}
	if got == nil || *got != want || provider.calls != 2 || lookups != 4 {
		t.Fatalf("second snapshot=%+v, provider calls=%d, lookups=%d", got, provider.calls, lookups)
	}
}

func TestNFS21MasqueStatusNoService(t *testing.T) {
	var server *CommandServer
	for _, candidate := range []*CommandServer{server, &CommandServer{}} {
		if got := candidate.GetNFMasqueSessionStatus("local-masque"); got == nil || *got != (NFMasqueSessionStatus{State: "service_unavailable"}) {
			t.Fatalf("missing service: %+v", got)
		}
		if got := candidate.GetNFMasqueSessionStatus(""); got == nil || *got != (NFMasqueSessionStatus{State: "invalid_tag"}) {
			t.Fatalf("empty tag: %+v", got)
		}
	}
}
