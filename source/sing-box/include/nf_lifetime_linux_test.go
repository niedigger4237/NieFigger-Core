//go:build cgo && nf_lifecycle_lab && with_quic && with_wireguard && with_gvisor

package include

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"weak"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/internal/nflifetime"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
)

type nf67Refs struct {
	instance weak.Pointer[box.Box]
	auto     weak.Pointer[group.AutoSelect]
	probe    weak.Pointer[group.URLTest]
}

func nf67Cycle(t *testing.T, config string, dst M.Socksaddr, i int) nf67Refs {
	t.Helper()
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := Context(parent)
	var o option.Options
	if err := json.UnmarshalContext(ctx, []byte(config), &o); err != nil {
		t.Fatal(err)
	}
	b, err := box.New(box.Options{Options: o, Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err = b.Start(); err != nil {
		t.Fatal(err)
	}
	dns := service.FromContext[adapter.DNSRouter](ctx)
	if dns == nil {
		t.Fatal("missing DNS")
	}
	addrs, err := dns.Lookup(ctx, "box.test", adapter.DNSQueryOptions{})
	if err != nil || len(addrs) != 1 || addrs[0].String() != "127.0.0.1" {
		t.Fatal(addrs, err)
	}
	auto, ok := b.Outbound().Outbound("auto")
	if !ok {
		t.Fatal("missing auto")
	}
	probe, ok := b.Outbound().Outbound("probe")
	if !ok {
		t.Fatal("missing urltest")
	}
	if err = nfExchange(ctx, auto, dst, []byte(fmt.Sprintf("box-%d", i))); err != nil {
		t.Fatal(err)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	return nf67Refs{weak.Make(b), weak.Make(auto.(*group.AutoSelect)), weak.Make(probe.(*group.URLTest))}
}

func nf67Sample(t *testing.T, count int, phase string, refs []nf67Refs) (int, int, int, int) {
	t.Helper()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	var rss int
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			rss, err = strconv.Atoi(strings.Fields(line)[1])
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets, boxes, auto, probe := 0, 0, 0, 0
	for _, fd := range fds {
		target, _ := os.Readlink("/proc/self/fd/" + fd.Name())
		if strings.HasPrefix(target, "socket:") {
			sockets++
		}
	}
	for _, r := range refs {
		if r.instance.Value() != nil {
			boxes++
		}
		if r.auto.Value() != nil {
			auto++
		}
		if r.probe.Value() != nil {
			probe++
		}
	}
	g := runtime.NumGoroutine()
	fmt.Printf("NF67,%d,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", count, phase, stats.HeapAlloc, stats.HeapInuse, rss, nflifetime.GlibcBytes(), g, len(fds), sockets, boxes, auto, probe, stats.NumGC)
	return len(fds), sockets, g, boxes + auto + probe
}

func TestNFS67Lifecycle(t *testing.T) {
	count := 100
	if raw := os.Getenv("NF67_COUNT"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 1000 {
			t.Fatal("invalid NF67_COUNT")
		}
		count = n
	}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		w.WriteHeader(204)
	}))
	defer local.Close()
	dst := nfEchoWithTimeout(t, 5*time.Minute)
	key := func() string { var v [32]byte; rand.Read(v[:]); return base64.StdEncoding.EncodeToString(v[:]) }
	p1, p2 := nf67Port(t), nf67Port(t)
	for p1 == p2 {
		p2 = nf67Port(t)
	}
	configs := [2]string{}
	for i, strategy := range []string{"random", "roundRobin"} {
		configs[i] = fmt.Sprintf(`{
  "log":{"disabled":true},
  "dns":{"servers":[{"type":"hosts","tag":"fixed","predefined":{"box.test":"127.0.0.1"}}]},
  "inbounds":[{"type":"socks","tag":"a","listen":"127.0.0.1","listen_port":%[1]d},{"type":"socks","tag":"b","listen":"127.0.0.1","listen_port":%[2]d}],
  "endpoints":[{"type":"wireguard","tag":"lazy","address":["10.67.0.1/32"],"private_key":"%[3]s","peers":[{"address":"127.0.0.1","port":12345,"public_key":"%[4]s","allowed_ips":["10.67.0.2/32"]}],"nf_lazy_build":true,"nf_managed_client":true}],
  "outbounds":[{"type":"direct","tag":"exit"},{"type":"socks","tag":"hop","server":"127.0.0.1","server_port":%[1]d},
  {"type":"socks","tag":"via","server":"127.0.0.1","server_port":%[2]d,"detour":"hop"},
  {"type":"auto_select","tag":"auto","strategy":"%[5]s","members":[{"tag":"chain","outbound":"via"}]},
  {"type":"urltest","tag":"probe","outbounds":["exit"],"url":"%[6]s","interval":"1m"}],
  "route":{"final":"exit","rule_set":[{"type":"inline","tag":"local","rules":[{"ip_cidr":["127.0.0.0/8"]}]}],"rules":[{"rule_set":"local","outbound":"exit"}]}
  }`, p1, p2, key(), key(), strategy, local.URL)
	}
	for i := 0; i < 4; i++ {
		nf67Cycle(t, configs[i%2], dst, i)
	}
	time.Sleep(100 * time.Millisecond)
	runtime.GC()
	runtime.GC()
	fd, sockets, g, _ := nf67Sample(t, 0, "warm", nil)
	refs := make([]nf67Refs, 0, count)
	for i := range count {
		refs = append(refs, nf67Cycle(t, configs[i%2], dst, i))
	}
	nf67Sample(t, count, "immediate", refs)
	for i := range 20 {
		time.Sleep(100 * time.Millisecond)
		runtime.GC()
		runtime.GC()
		f, n, after, live := nf67Sample(t, count, fmt.Sprintf("settle%d", i+1), refs)
		if f <= fd && n <= sockets && after <= g+2 && live == 0 {
			return
		}
	}
	t.Fatal("unsettled Box resources")
}
