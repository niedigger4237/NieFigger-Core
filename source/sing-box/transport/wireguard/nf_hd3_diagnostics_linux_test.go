//go:build with_gvisor && !android

package wireguard

import (
	"fmt"
	"reflect"
	"regexp"
	"sync"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

type hdRecorder struct {
	logger.ContextLogger
	mu    sync.Mutex
	lines []string
}

func (r *hdRecorder) Info(args ...any) {
	if len(args) == 0 || args[0] != "HD3 stage=" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprint(args...))
}

func TestHD3AuthenticatedEvents(t *testing.T) {
	o, _, _ := HDFixture(t)
	r := &hdRecorder{ContextLogger: o.Logger}
	o.Logger = r
	e := HDEndpoint(t, o)
	if err := e.StartDetour(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.Lookup(o.NFHandshakeDetour.ProbeDNS).ExpireCurrentKeypairs()
	if err := e.challenge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if e.BindUpdate() == nil || e.TransportReady() {
		t.Fatal("session survived reset")
	}
	e.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	var got []string
	pattern := regexp.MustCompile(`^HD3 stage=([A-Z_]+) stage_ms=[0-9]+ total_ms=[0-9]+$`)
	for _, line := range r.lines {
		match := pattern.FindStringSubmatch(line)
		if match == nil {
			t.Fatal("unexpected or sensitive fields in HD3 diagnostics")
		}
		got = append(got, match[1])
	}
	want := []string{"WARP_CONNECT", "WG_HANDSHAKE", "WG_AUTHENTICATED", "DIRECT_PROBE", "SESSION_CONFIRMED", "HELPER_SOCKET_RELEASED", "DIRECT_ACTIVE", "REKEY", "NETWORK_CHANGED", "CLOSED"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unexpected stages: %v", got)
	}
}
