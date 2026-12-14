//go:build windows && nf_windows_tun_integration

package tun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"github.com/sagernet/sing-tun/internal/wintun"

	"golang.org/x/sys/windows"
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
	nfAwaitRemoval(t, name)
}

func nfAwaitRemoval(t *testing.T, name string) {
	t.Helper()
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

func TestNFWindowsRoutePlan(t *testing.T) {
	o := Options{AutoRoute: true, Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.29.254.1/30")}, Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd42:29:254::1/126")}}
	routes, err := o.BuildAutoRouteRanges(false)
	if err != nil || !slices.Equal(routes, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}) {
		t.Fatalf("full plan: %v %v", routes, err)
	}
	for _, mode := range []string{DNSModeNative, DNSModeHijack, DNSModeDisabled} {
		o.DNSMode = mode
		if o.DNSModeOrDefault() != mode {
			t.Fatal(mode)
		}
		if mode != DNSModeDisabled {
			dns, err := o.DNSServerAddress()
			if err != nil || !slices.Equal(dns, []netip.Addr{netip.MustParseAddr("172.29.254.2"), netip.MustParseAddr("fd42:29:254::2")}) {
				t.Fatalf("%s DNS: %v %v", mode, dns, err)
			}
		}
	}
}

func TestNFWindowsRollback(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable elevated Windows runner")
	}
	if os.Getenv("NF_CRASH_CHILD") == "1" {
		dev, err := New(Options{Name: fmt.Sprintf("NF-Exit-%d", os.Getpid()), EXP_ExternalConfiguration: true})
		if err != nil {
			t.Fatal(err)
		}
		defer dev.Close()
		os.Exit(37) // deliberately bypass all Go cleanup
	}
	t.Run("exit", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNFWindowsRollback$")
		cmd.Env = append(os.Environ(), "NF_CRASH_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 37 {
			t.Fatalf("child: %v %s", err, out)
		}
		name := fmt.Sprintf("NF-Exit-%d", cmd.Process.Pid)
		nfAwaitRemoval(t, name)
		dev, err := New(Options{Name: name, EXP_ExternalConfiguration: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		nfAwaitRemoval(t, name)
	})
	t.Run("configure", func(t *testing.T) {
		name := fmt.Sprintf("NF-DNS-%d", os.Getpid())
		dev, err := New(Options{Name: name, MTU: 1400, Inet4Address: []netip.Prefix{netip.MustParsePrefix("192.0.2.11/32")}, DNSMode: DNSModeNative})
		if err == nil {
			dev.Close()
			t.Fatal("accepted missing DNS peer")
		}
		if !strings.Contains(err.Error(), "no IPv4 server configured") {
			t.Fatal(err)
		}
		nfAwaitRemoval(t, name)
	})
	t.Run("duplicateRoute", func(t *testing.T) {
		name := fmt.Sprintf("NF-Route-%d", os.Getpid())
		p := netip.MustParsePrefix("203.0.113.61/32")
		dev, err := New(Options{Name: name, MTU: 1400, Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.29.254.1/30")}, DNSMode: DNSModeDisabled})
		if err != nil {
			t.Fatal(err)
		}
		defer dev.Close()
		luid := winipcfg.LUID(dev.(*NativeTun).adapter.LUID())
		err = addRouteList(luid, []netip.Prefix{p, p}, netip.MustParseAddr("172.29.254.2"), netip.Addr{}, 0)
		if !errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
			t.Fatalf("duplicate: %v", err)
		}
		if err := dev.Close(); err != nil {
			t.Fatal(err)
		}
		nfAwaitRemoval(t, name)
		rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if r.InterfaceLUID == luid {
				t.Fatal("residual route", r)
			}
		}
	})
}
