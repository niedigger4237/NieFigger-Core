package diagnostics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/nfsessionobserver"
)

// loadCapture receives an aggregate recorded inside the isolated CI job.
func loadCapture[T any](t *testing.T, path string, fields []string) T {
	t.Helper()
	var value T
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 4096 {
		t.Fatalf("invalid local capture file: %s", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) != len(fields) {
		t.Fatalf("unexpected capture field count: %s", filepath.Base(path))
	}
	for _, field := range fields {
		if _, ok := keys[field]; !ok {
			t.Fatalf("missing capture field: %s", field)
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		t.Fatal("unexpected trailing capture content")
	}
	return value
}

func TestNFS37ReplayLocalObservations(t *testing.T) {
	dir := os.Getenv("NF_S37_OBSERVATION_DIR")
	if dir == "" {
		t.Skip("requires captures from isolated S37 CI")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 6 {
		t.Fatalf("expected exactly six local captures, got %d", len(entries))
	}
	masqueFields := []string{"State", "HTTPMajor", "PublishedAtMillis", "RetryAtMillis", "ConsecutiveSetupFailures"}
	for _, major := range []int{2, 3} {
		t.Run(fmt.Sprintf("MASQUE_HTTP%d", major), func(t *testing.T) {
			reader := newReader(t, time.Minute)
			for _, phase := range []string{"published", "retired"} {
				filename := fmt.Sprintf("masque-http%d-%s.json", major, phase)
				capture := loadCapture[adapter.NFMasqueSessionStatus](t, filepath.Join(dir, filename), masqueFields)
				if phase == "published" {
					if capture.State != "session_published" || capture.HTTPMajor != int32(major) ||
						capture.PublishedAtMillis <= 0 || capture.RetryAtMillis != 0 || capture.ConsecutiveSetupFailures != 0 {
						t.Fatalf("unexpected published local capture for HTTP%d", major)
					}
				} else if capture != (adapter.NFMasqueSessionStatus{State: "cancelled"}) {
					t.Fatalf("unexpected retired local capture for HTTP%d", major)
				}
				provider := &masqueProvider{get: func() adapter.NFMasqueSessionStatus { return capture }}
				got := reader.ReadMASQUE(provider)
				if !got.Accepted || got.Value == nil || *got.Value != capture {
					t.Fatalf("local capture rejected: %s", filename)
				}
				report := reader.Snapshot()
				if report.MASQUE.State != nfsessionobserver.Present || report.WireGuard.State != nfsessionobserver.NotObserved {
					t.Fatal("MASQUE capture changed unrelated source")
				}
			}
		})
	}
	t.Run("WireGuard_native", func(t *testing.T) {
		reader := newReader(t, time.Minute)
		fields := []string{"Status", "DeviceState", "PeerCount", "None", "Handshaking", "Established", "Expired", "Unknown"}
		for _, phase := range []string{"established", "retired"} {
			filename := "wireguard-" + phase + ".json"
			capture := loadCapture[adapter.NFWireGuardSessionStatus](t, filepath.Join(dir, filename), fields)
			// Native snapshots provide no TransportReady field; its zero
			// value here is not interpreted as transport readiness.
			if capture.TransportReady || capture.Status != "sampled" || capture.PeerCount != 1 || capture.Unknown != 0 {
				t.Fatalf("invalid native aggregate: %s", filename)
			}
			if phase == "established" {
				if capture.DeviceState != "up" || capture.Established != 1 {
					t.Fatal("missing established native observation")
				}
			} else if capture.DeviceState != "down" || capture.Established != 0 || capture.None != 1 {
				t.Fatal("missing retired native observation")
			}
			provider := &wireGuardProvider{get: func() adapter.NFWireGuardSessionStatus { return capture }}
			got := reader.ReadWireGuard(provider)
			if !got.Accepted || got.Value == nil || *got.Value != capture {
				t.Fatalf("local capture rejected: %s", filename)
			}
			report := reader.Snapshot()
			if report.WireGuard.State != nfsessionobserver.Present || report.MASQUE.State != nfsessionobserver.NotObserved {
				t.Fatal("WireGuard capture changed unrelated source")
			}
		}
	})
}
