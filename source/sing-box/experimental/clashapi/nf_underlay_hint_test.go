package clashapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNieFiggerUnderlayHintAdmission(t *testing.T) {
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

func TestNieFiggerUnderlayHintRefillCooldown(t *testing.T) {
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
