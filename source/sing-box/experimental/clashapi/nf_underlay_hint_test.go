package clashapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"os"
	"fmt"
	"sync"

	"github.com/go-chi/chi/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
)

func TestNFPatchZZUnderlayHintAdmission(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	handler := nfUnderlayHintHandler(ctx, 42, func() bool { calls++; return true }, nil, time.Now)
	post := func(remote, body string, want int) {
		req := httptest.NewRequest("POST", "/nf/recovery/underlay", strings.NewReader(body))
		req.RemoteAddr = remote
		out := httptest.NewRecorder()
		handler(out, req)
		if out.Code != want { t.Fatalf("status %d, want %d", out.Code, want) }
	}
	post("192.0.2.1:5000", `{"pid":42,"sequence":1}`, http.StatusForbidden)
	post("127.0.0.1:5000", `{"pid":41,"sequence":1}`, http.StatusBadRequest)
	post("127.0.0.1:5000", `{"pid":42,"sequence":0}`, http.StatusBadRequest)
	post("127.0.0.1:5000", `{"pid":42,"sequence":1,"reset":true}`, http.StatusBadRequest)
	post("127.0.0.1:5000", `{"pid":42,"sequence":2}`, http.StatusNoContent)
	post("127.0.0.1:5000", `{"pid":42,"sequence":1}`, http.StatusNoContent)
	post("127.0.0.1:5000", `{"pid":42,"sequence":2}`, http.StatusNoContent)
	if calls != 1 { t.Fatalf("scan calls %d", calls) }
	cancel()
	post("127.0.0.1:5000", `{"pid":42,"sequence":3}`, http.StatusServiceUnavailable)
	if calls != 1 { t.Fatal("scan after close") }
}

func TestNFPatchZZUnderlayHintRefillCooldown(t *testing.T) {
	stamp := time.Now()
	var scans, refills int
	handler := nfUnderlayHintHandler(context.Background(), 42, func() bool { scans++; return true }, func(name string) {
		if name != "rmnet_data1" { t.Fatal(name) }
		refills++
	}, func() time.Time { return stamp })
	post := func(body string, want int) {
		req := httptest.NewRequest("POST", "/nf/recovery/underlay", strings.NewReader(body))
		req.RemoteAddr = "127.0.0.1:5000"
		out := httptest.NewRecorder()
		handler(out, req)
		if out.Code != want { t.Fatalf("status %d want %d", out.Code, want) }
	}
	post(`{"pid":42,"sequence":1}`, 204)
	post(`{"pid":42,"sequence":2,"same_interface":"rmnet_data1"}`, 204)
	post(`{"pid":42,"sequence":2,"same_interface":"rmnet_data1"}`, 204)
	post(`{"pid":42,"sequence":3,"same_interface":"rmnet_data1"}`, 204)
	post(`{"pid":42,"sequence":4,"same_interface":"bad/name"}`, 400)
	if scans != 3 || refills != 1 { t.Fatalf("scans=%d refills=%d", scans, refills) }
	stamp = stamp.Add(time.Minute)
	post(`{"pid":42,"sequence":5,"same_interface":"rmnet_data1"}`, 204)
	if scans != 4 || refills != 2 { t.Fatalf("scans=%d refills=%d", scans, refills) }
}

type nfHintMonitor struct {
	tun.DefaultInterfaceMonitor
	scans int
}
func (m *nfHintMonitor) RequestNieFiggerInterfaceCheck() bool { m.scans++;return true }
type nfHintNetwork struct {
	adapter.NetworkManager
	monitor *nfHintMonitor
}
func (n nfHintNetwork) AutoDetectInterface() bool { return true }
func (n nfHintNetwork) InterfaceMonitor() tun.DefaultInterfaceMonitor { return n.monitor }

type nfHintEndpoint struct {
	adapter.Endpoint
	names []string
}
func (e *nfHintEndpoint) NotifyAndroidSameInterface(name string) { e.names=append(e.names,name) }

func TestNFPatchZZUnderlayHintRegistration(t *testing.T) {
	for _,tc:=range []struct{
		android bool
		secret,address,auth string
		want int
	}{
		{false,"s","127.0.0.1:9090","Bearer s",404},
		{true,"","127.0.0.1:9090","",404},
		{true,"s","0.0.0.0:9090","Bearer s",404},
		{true,"s","127.0.0.1:9090","",401},
		{true,"s","127.0.0.1:9090","Bearer s",204},
	} {
		monitor:=new(nfHintMonitor)
		ep:=new(nfHintEndpoint)
		s:=&Server{ctx:context.Background(),logger:log.NewNOPFactory().Logger(),network:nfHintNetwork{monitor:monitor},endpoint:nfPowerManager{endpoints:[]adapter.Endpoint{ep}}}
		r:=chi.NewRouter()
		r.Group(func(r chi.Router){r.Use(authentication(tc.secret));s.registerNFUnderlay(r,tc.android,tc.secret,tc.address)})
		req:=httptest.NewRequest(http.MethodPost,"/nf/recovery/underlay",strings.NewReader(fmt.Sprintf("{\"pid\":%d,\"sequence\":1,\"same_interface\":\"wlan0\"}",os.Getpid())))
		req.RemoteAddr="127.0.0.1:1234"
		req.Header.Set("Authorization",tc.auth)
		out:=httptest.NewRecorder()
		r.ServeHTTP(out,req)
		if out.Code!=tc.want { t.Fatalf("registration: %d want %d",out.Code,tc.want) }
		if (monitor.scans==1)!=(tc.want==204)||(len(ep.names)==1)!=(tc.want==204) { t.Fatal("unexpected dispatch") }
	}
}

func TestNFPatchZZUnderlayHintUnavailableAndConcurrent(t *testing.T) {
	available:=false
	var sequences int
	h:=nfUnderlayHintHandler(context.Background(),42,func()bool{
		if !available {return false}
		sequences++
		return true
	},nil,time.Now)
	post:=func(seq int)int{
		req:=httptest.NewRequest(http.MethodPost,"/nf/recovery/underlay",strings.NewReader(fmt.Sprintf("{\"pid\":42,\"sequence\":%d}",seq)))
		req.RemoteAddr="127.0.0.1:1234"
		out:=httptest.NewRecorder()
		h(out,req)
		return out.Code
	}
	if post(100)!=503 {t.Fatal("unavailable monitor accepted")}
	available=true
	if post(1)!=204||sequences!=1 {t.Fatal("failed hint consumed sequence")}
	var wg sync.WaitGroup
	for i:=2;i<=32;i++{
		wg.Add(1)
		go func(seq int){defer wg.Done();if post(seq)!=204 {t.Error("concurrent hint rejected")}}(i)
	}
	wg.Wait()
	before:=sequences
	if post(32)!=204||sequences!=before {t.Fatal("latest sequence not retained")}
}
