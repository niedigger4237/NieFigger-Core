package clashapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
)

type nfTotalsOutbound struct {
	adapter.Outbound
}

func (nfTotalsOutbound) Tag() string  { return "exit" }
func (nfTotalsOutbound) Type() string { return "direct" }

func TestNFPatchZZClashTrafficTotals(t *testing.T) {
	m := trafficcontrol.NewManager()
	reg := chainstats.NewRegistry()
	m.ConfigureChainCounters(reg, []string{"exit"}, nil)
	out := nfTotalsOutbound{}
	meta := adapter.InboundContext{Inbound: "tun-in", OutboundChain: []adapter.Outbound{out}}
	ctx := context.Background()
	closed := m.RoutedFlow(ctx, meta, nil, out)
	closed.AttachFlow(nil)
	closed.CountForward(10)
	closed.CountReverse(20)
	closed.CloseFlow(0)
	active := m.RoutedFlow(ctx, meta, nil, out)
	active.AttachFlow(nil)
	defer active.CloseFlow(0)

	done := make(chan struct{})
	handler := traffic(ctx, m)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		handler(w, r)
	}))
	defer server.Close()
	requestCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, server.URL+"/traffic", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	dec := json.NewDecoder(resp.Body)
	check := func(up, down, totalUp, totalDown int64) {
		t.Helper()
		var got map[string]int64
		if err := dec.Decode(&got); err != nil {
			t.Fatal(err)
		}
		want := map[string]int64{"up": up, "down": down, "uploadTotal": totalUp, "downloadTotal": totalDown}
		if len(got) != len(want) {
			t.Fatalf("fields = %v", got)
		}
		for key, value := range want {
			if actual, ok := got[key]; !ok || actual != value {
				t.Fatalf("%s = %d (present %t), want %d", key, actual, ok, value)
			}
		}
	}
	check(0, 0, 10, 20)
	active.CountForward(7)
	active.CountReverse(11)
	active.CloseFlow(0)
	m.Clear()
	check(7, 11, 17, 31)
	check(0, 0, 17, 31)
	if got := reg.Snapshot()["route:exit"]; got != (chainstats.Bytes{TX: 17, RX: 31}) {
		t.Fatalf("chain counters = %+v", got)
	}
	snapshot := connectionsSnapshot(m)
	if snapshot["uploadTotal"] != int64(17) || snapshot["downloadTotal"] != int64(31) {
		t.Fatalf("connections totals = %v", snapshot)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("traffic handler did not stop after request cancellation")
	}
}

func TestNFPatchZZClashTrafficCancellation(t *testing.T) {
	for _, coreCanceled := range []bool{false, true} {
		coreCtx, stopCore := context.WithCancel(context.Background())
		reqCtx, stopReq := context.WithCancel(context.Background())
		if coreCanceled {
			stopCore()
		} else {
			stopReq()
		}
		done := make(chan struct{})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/traffic", nil).WithContext(reqCtx)
		go func() {
			defer close(done)
			traffic(coreCtx, trafficcontrol.NewManager())(rec, req)
		}()
		select {
		case <-done:
			if rec.Body.Len() != 0 {
				t.Error("canceled handler emitted a sample")
			}
		case <-time.After(750 * time.Millisecond):
			t.Error("handler did not stop before first tick")
		}
		stopReq()
		stopCore()
		<-done
	}
}
