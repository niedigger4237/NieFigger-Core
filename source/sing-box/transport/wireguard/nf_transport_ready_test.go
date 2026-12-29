package wireguard

import (
	"errors"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

func TestNFPatch0025TransportReadyStages(t *testing.T) {
	for _, domain := range []bool{false, true} {
		name := "numeric"
		if domain { name = "domain" }
		t.Run(name, func(t *testing.T) {
			e := &Endpoint{}
			if domain { e.peers = []peerConfig{{destination: M.ParseSocksaddr("example.com:51820")}} }
			calls := 0
			start := func() error {
				calls++
				if e.TransportReady() { t.Fatal("published before transport startup completed") }
				return nil
			}
			if e.TransportReady() { t.Fatal("new endpoint ready") }
			if err := e.startForStage(false, start); err != nil { t.Fatal(err) }
			if e.TransportReady() == domain { t.Fatal("wrong readiness during Start") }
			if err := e.startForStage(true, start); err != nil { t.Fatal(err) }
			if !e.TransportReady() || calls != 1 { t.Fatalf("wrong final readiness: calls=%d", calls) }
		})
	}
}

func TestNFPatch0025TransportReadyFailedStart(t *testing.T) {
	e := &Endpoint{}
	want := errors.New("transport startup failed")
	if err := e.startForStage(false, func() error { return want }); !errors.Is(err, want) {
		t.Fatalf("startup error changed: %v", err)
	}
	if e.TransportReady() { t.Fatal("failed endpoint published") }
}
