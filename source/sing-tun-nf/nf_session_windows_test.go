//go:build windows && nf_windows_tun_integration

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/internal/wintun"
)

func TestNFSessionRollback(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable elevated Windows runner")
	}
	name := fmt.Sprintf("NF-Fail-%d", os.Getpid())
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("adapter already exists")
	}
	injected := errors.New("session failure")
	var held *wintun.Adapter
	defer func() { runtime.KeepAlive(held) }()
	_, err := newWindowsTun(Options{Name: name}, func(a *wintun.Adapter, _ uint32) (wintun.Session, error) {
		held = a
		if _, err := net.InterfaceByName(name); err != nil {
			t.Fatal(err)
		}
		return wintun.Session{}, injected
	})
	if !errors.Is(err, injected) {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		list, err := net.Interfaces()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, i := range list {
			if i.Name == name {
				found = true
			}
		}
		if !found {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("adapter retained after session failure")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
