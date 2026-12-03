package clashapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
)

type nfUnderlayRequest struct {
	PID int `json:"pid"`
	Sequence int64 `json:"sequence"`
	SameInterface string `json:"same_interface,omitempty"`
}

// Staged alongside the existing power route. Register inside the
// authenticated controller group when the full recovery integration is enabled.
func (s *Server) registerNFUnderlay(r chi.Router, android bool, secret, address string) {
	if android && secret != "" && nfRecoveryLoopback(address) {
		r.Post("/nf/recovery/underlay",s.nfUnderlayHandler())
	}
}

// A hint never chooses an interface or restarts a device. The native
// monitor retains ownership of actual route and interface transitions.
func (s *Server) nfUnderlayHandler() http.HandlerFunc {
	return nfUnderlayHintHandler(s.ctx, os.Getpid(), func() bool {
		if service.FromContext[adapter.PlatformInterface](s.ctx) != nil ||
			s.network == nil || !s.network.AutoDetectInterface() {
			return false
		}
		monitor, ok := s.network.InterfaceMonitor().(interface{ RequestNieFiggerInterfaceCheck() bool })
		if !ok {
			return false
		}
		if monitor.RequestNieFiggerInterfaceCheck() {
			s.logger.Info("ROOT underlay: native interface rescan requested")
		}
		return true
	}, func(name string) {
		if s.endpoint == nil {
			return
		}
		for _, ep := range s.endpoint.Endpoints() {
			if listener, ok := ep.(interface{ NotifyAndroidSameInterface(string) }); ok {
				listener.NotifyAndroidSameInterface(name)
			}
		}
	}, time.Now)
}

func nfUnderlayHintHandler(ctx context.Context, pid int, requestScan func() bool, refill func(string), now func() time.Time) http.HandlerFunc {
	var access sync.Mutex
	var lastSequence int64
	var lastRefill time.Time
	return func(w http.ResponseWriter, r *http.Request) {
		if !nfRecoveryLoopback(r.RemoteAddr) {
			http.Error(w, "loopback required", http.StatusForbidden)
			return
		}
		var request nfUnderlayRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF ||
			request.PID != pid || request.Sequence <= 0 || !nfValidInterfaceHint(request.SameInterface) {
			http.Error(w, "invalid underlay hint", http.StatusBadRequest)
			return
		}
		access.Lock()
		defer access.Unlock()
		if ctx.Err() != nil || r.Context().Err() != nil {
			http.Error(w, "core not running", http.StatusServiceUnavailable)
			return
		}
		if request.Sequence <= lastSequence {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if requestScan == nil || !requestScan() {
			http.Error(w, "native monitor unavailable", http.StatusServiceUnavailable)
			return
		}
		lastSequence = request.Sequence
		// An independent cooldown prevents mobile flapping from bypassing
		// the existing recovery budget. A normal rescan is still requested.
		if request.SameInterface != "" && refill != nil {
			stamp := now()
			if lastRefill.IsZero() || stamp.Sub(lastRefill) >= time.Minute {
				lastRefill = stamp
				refill(request.SameInterface)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// Empty means a rescan-only hint. Linux IFNAMSIZ includes the NUL byte.
func nfValidInterfaceHint(name string) bool {
	if len(name) > 15 { return false }
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
