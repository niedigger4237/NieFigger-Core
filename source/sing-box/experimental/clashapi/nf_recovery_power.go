package clashapi

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/go-chi/chi/v5"
)

func nfRecoveryLoopback(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}

type nfRecoveryPowerRequest struct {
	PID      int   `json:"pid"`
	Sequence int64 `json:"sequence"`
	Idle     bool  `json:"idle"`
	Refill   bool  `json:"refill"`
}

// Staged during migration. Do not call from NewServer until the native
// recovery-only idle lease and refill backend have been reviewed and wired.
// Call only inside the existing authenticated controller group.
func (s *Server) registerNFRecoveryPower(r chi.Router, android bool, secret, address string) {
	if android && secret != "" && nfRecoveryLoopback(address) {
		r.Post("/nf/recovery/power", s.nfRecoveryPowerHandler())
	}
}

// Registered only on an authenticated loopback Android controller. The
// PID and monotonic app sequence reject requests intended for an older
// core process or an older power state. No command starts a tunnel.
func (s *Server) nfRecoveryPowerHandler() http.HandlerFunc {
	var access sync.Mutex
	var lastSequence int64
	return func(w http.ResponseWriter, r *http.Request) {
		if !nfRecoveryLoopback(r.RemoteAddr) {
			http.Error(w, "loopback required", http.StatusForbidden)
			return
		}
		var request nfRecoveryPowerRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512)).Decode(&request); err != nil ||
			request.PID != os.Getpid() || request.Sequence <= 0 {
			http.Error(w, "invalid recovery request", http.StatusBadRequest)
			return
		}
		access.Lock()
		defer access.Unlock()
		if request.Sequence <= lastSequence {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if s.ctx.Err() != nil || s.endpoint == nil || r.Context().Err() != nil {
			http.Error(w, "core not running", http.StatusServiceUnavailable)
			return
		}
		lastSequence = request.Sequence
		for _, endpoint := range s.endpoint.Endpoints() {
			if listener, ok := endpoint.(interface{ SetAndroidRootRecoveryPower(bool, bool) }); ok {
				listener.SetAndroidRootRecoveryPower(request.Idle, request.Refill)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
