//go:build with_manager

package include

import (
	"os"
	"path/filepath"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
)

func nfDBHandles(t *testing.T, path string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range entries {
		target, _ := os.Readlink(filepath.Join("/proc/self/fd", entry.Name()))
		if target == path {
			count++
		}
	}
	return count
}

func TestNFS66ManagerOwnership(t *testing.T) {
	for _, mode := range []string{"started", "unstarted", "duplicate", "later-error"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "manager.db")
			for range 3 {
				cfg := option.Service{Tag: "db", Type: "manager", Options: &option.ManagerServiceOptions{Database: option.ManagerServiceDatabase{Driver: "sqlite", DSN: path}}}
				opts := option.Options{Log: &option.LogOptions{Disabled: true}, Services: []option.Service{cfg}}
				switch mode {
				case "duplicate":
					opts.Services = append(opts.Services, cfg)
				case "later-error":
					opts.Outbounds = []option.Outbound{{Type: "nf-invalid"}}
				}
				instance, err := box.New(box.Options{Context: Context(t.Context()), Options: opts})
				if mode == "started" || mode == "unstarted" {
					if err != nil {
						t.Fatal(err)
					}
					if nfDBHandles(t, path) == 0 {
						t.Fatal("missing database during construction")
					}
					if mode == "started" {
						if err := instance.Start(); err != nil {
							t.Fatal(err)
						}
					}
					if err := instance.Close(); err != nil {
						t.Fatal(err)
					}
					if err := instance.Close(); err != nil {
						t.Fatal(err)
					}
				} else if err == nil {
					instance.Close()
					t.Fatal("accepted invalid configuration")
				}
				if n := nfDBHandles(t, path); n != 0 {
					t.Fatalf("%d manager database descriptors after %s", n, mode)
				}
			}
		})
	}
}
