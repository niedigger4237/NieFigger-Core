package clashapi

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type apiAutoManager struct {
	adapter.OutboundManager
	entries map[string]adapter.Outbound
}

func (m *apiAutoManager) Outbound(name string) (adapter.Outbound, bool) {
	entry, ok := m.entries[name]
	return entry, ok
}
func (m *apiAutoManager) Outbounds() []adapter.Outbound {
	return []adapter.Outbound{m.entries["auto"], m.entries["a"], m.entries["b"]}
}
func (m *apiAutoManager) Default() adapter.Outbound { return m.entries["auto"] }

type apiAutoMember struct {
	adapter.Outbound
	tag   string
	dials atomic.Int32
}

func (m *apiAutoMember) Tag() string            { return m.tag }
func (m *apiAutoMember) Type() string           { return C.TypeVLESS }
func (m *apiAutoMember) Dependencies() []string { return nil }
func (m *apiAutoMember) Network() []string      { return []string{"tcp", "udp"} }
func (m *apiAutoMember) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	m.dials.Add(1)
	if m.tag == "b" {
		return nil, errors.New("offline")
	}
	time.Sleep(42 * time.Millisecond)
	client, peer := net.Pipe()
	go func() {
		defer peer.Close()
		req, err := http.ReadRequest(bufio.NewReader(peer))
		if err == nil {
			req.Body.Close()
			io.WriteString(peer, "HTTP/1.1 204 No Content\r\n\r\n")
		}
	}()
	return client, nil
}

func autoServer(t *testing.T, strategy string) (*Server, *group.AutoSelect) {
	t.Helper()
	m := &apiAutoManager{entries: map[string]adapter.Outbound{"a": &apiAutoMember{tag: "a"}, "b": &apiAutoMember{tag: "b"}}}
	ctx := service.ContextWith[adapter.OutboundManager](t.Context(), m)
	logger := log.NewNOPFactory().Logger()
	opts := option.AutoSelectOutboundOptions{Strategy: strategy, Members: []option.AutoSelectMember{{Tag: "original-A", Outbound: "a"}, {Tag: "original-B", Outbound: "b"}}}
	if strategy == "leastLoad" {
		opts.Observer = &option.AutoSelectObserverOptions{Type: "observatory", EnableConcurrency: true, Destination: "http://probe.invalid/?private-marker", Interval: badoption.Duration(time.Hour)}
	}
	out, err := group.NewAutoSelect(ctx, nil, logger, "auto", opts)
	if err != nil {
		t.Fatal(err)
	}
	m.entries["auto"] = out
	g := out.(*group.AutoSelect)
	scope := adapter.NewScope(ctx, logger)
	t.Cleanup(func() { scope.Close() })
	for _, stage := range adapter.ListStartStages {
		if err := scope.Start("auto", g, stage); err != nil {
			t.Fatal(err)
		}
	}
	return &Server{ctx: ctx, outbound: m, urlTestHistory: urltest.NewHistoryStorage()}, g
}

func autoResponse(t *testing.T, r http.Handler, path string) string {
	t.Helper()
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "private-marker") {
		t.Fatalf("status or data leak: %d", w.Code)
	}
	return w.Body.String()
}

func TestAutoSelectClashStatusAndDelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, g := autoServer(t, "leastLoad")
		groups := groupRouter(server)
		proxies := proxyRouter(server, nil)
		synctest.Wait()
		if !strings.Contains(autoResponse(t, groups, "/auto"), "pending") {
			t.Fatal("missing pending status")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if _, err := g.SelectForConnection(t.Context(), "tcp"); err != nil {
			t.Fatal(err)
		}
		for _, handler := range []http.Handler{groups, proxies} {
			var info struct {
				Type   string
				All    []string
				Now    string
				Status group.AutoSelectStatus `json:"auto_select"`
			}
			body := autoResponse(t, handler, "/auto")
			if err := json.Unmarshal([]byte(body), &info); err != nil {
				t.Fatal(err)
			}
			s := info.Status
			if info.Type != "AutoSelect" || info.Now != "" || !slices.Equal(info.All, []string{"a", "b"}) ||
				s.Strategy != "leastLoad" || s.Observer != "observatory" || s.State != "running" || len(s.Members) != 2 ||
				s.Members[0].Tag != "original-A" || s.Members[0].Outbound != "a" || s.Members[0].LastCheck == nil ||
				s.Members[0].DelayMS == nil || *s.Members[0].DelayMS != 42 || s.Members[1].State != "unavailable" ||
				!slices.Equal(s.TCPPool, []string{"a"}) || !slices.Equal(s.UDPPool, []string{"a"}) {
				t.Fatal(body)
			}
		}
		if !strings.Contains(autoResponse(t, groups, "/"), "leastLoad") {
			t.Fatal("missing group listing")
		}
		if got := strings.TrimSpace(autoResponse(t, groups, "/auto/delay")); got != `{"a":42}` {
			t.Fatal(got)
		}
		for _, tag := range []string{"a", "b"} {
			member, _ := server.outbound.Outbound(tag)
			if member.(*apiAutoMember).dials.Load() != 1 || server.urlTestHistory.LoadURLTestHistory(tag) != nil {
				t.Fatal("API triggered a probe or polluted URLTest")
			}
		}
	})
}

func TestAutoSelectReadOnlyAndTraffic(t *testing.T) {
	server, g := autoServer(t, "roundRobin")
	for _, tag := range []string{"a", "b"} {
		autoResponse(t, groupRouter(server), "/auto")
		member, err := g.SelectForConnection(t.Context(), "tcp")
		if err != nil || member.Tag() != tag {
			t.Fatal("API advanced roundRobin")
		}
		for _, routes := range [][]string{{"auto", tag}, {"auto"}} {
			registry := chainstats.NewRegistry()
			m := trafficcontrol.NewManager()
			m.ConfigureChainCounters(registry, routes, nil)
			meta := adapter.InboundContext{Inbound: "tun-in", OutboundChain: []adapter.Outbound{g, member}}
			flow := m.RoutedFlow(t.Context(), meta, nil, g)
			flow.AttachFlow(nil)
			flow.CountForward(7)
			flow.CountReverse(11)
			flow.CloseFlow(0)
			counters := registry.Snapshot()
			want := routes[len(routes)-1]
			if counters["route:"+want] != (chainstats.Bytes{TX: 7, RX: 11}) || (len(routes) > 1 && counters["route:auto"] != (chainstats.Bytes{})) {
				t.Fatal(counters)
			}
			if up, down := m.Total(); up != 7 || down != 11 {
				t.Fatalf("double count: %d %d", up, down)
			}
		}
	}
}
