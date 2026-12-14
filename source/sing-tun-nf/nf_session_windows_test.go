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
	"unsafe"

	"github.com/sagernet/sing-tun/internal/winipcfg"
	"github.com/sagernet/sing-tun/internal/wintun"
	"github.com/sagernet/sing-tun/internal/winsys"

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

// Validate the actual Windows per-interface DNS configuration without changing
// the default route or enabling globally blocking Strict Route filters.
func TestNFWindowsDNSConfiguration(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable elevated Windows runner")
	}
	query := func(script string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script).CombinedOutput()
		if err != nil {
			t.Fatalf("query Windows DNS: %v %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	snapshot := func() string {
		return query(`Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object { "$($_.InterfaceIndex) $($_.AddressFamily) $($_.ServerAddresses -join ',')" }`)
	}
	before := snapshot()
	for _, mode := range []string{DNSModeDisabled, DNSModeNative, DNSModeHijack} {
		t.Run(mode, func(t *testing.T) {
			name := fmt.Sprintf("NF-DNSMode-%d-%s", os.Getpid(), mode)
			if _, err := net.InterfaceByName(name); err == nil {
				t.Fatal("test adapter already exists")
			}
			dev, err := New(Options{
				Name: name, MTU: 1400, DNSMode: mode,
				Inet4Address: []netip.Prefix{netip.MustParsePrefix("172.29.254.1/30")},
				Inet6Address: []netip.Prefix{netip.MustParsePrefix("fd42:29:254::1/126")},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := dev.Close(); err != nil {
					t.Errorf("close DNS test adapter: %v", err)
				}
				nfAwaitRemoval(t, name)
				if after := snapshot(); after != before {
					t.Errorf("DNS configuration changed on existing interfaces: before=%q after=%q", before, after)
				}
			}()
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			for _, family := range []string{"IPv4", "IPv6"} {
				got := query(fmt.Sprintf("(Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily %s).ServerAddresses", iface.Index, family))
				want := ""
				if mode != DNSModeDisabled {
					if family == "IPv4" {
						want = "172.29.254.2"
					} else {
						want = "fd42:29:254::2"
					}
				}
				// Windows may report the three legacy site-local DNS
				// defaults when no IPv6 DNS server is explicitly set.
				// Accept only this exact default set, not arbitrary fec0/10
				// addresses or additional servers. This is a configuration
				// assertion, not a DNS traffic or leak test.
				if mode == DNSModeDisabled && family == "IPv6" && got != "" {
					defaults := strings.Fields(got)
					slices.Sort(defaults)
					if slices.Equal(defaults, []string{"fec0:0:0:ffff::1", "fec0:0:0:ffff::2", "fec0:0:0:ffff::3"}) {
						t.Logf("PASS disabled IPv6: Windows default DNS entries only: %q", got)
						continue
					}
				}
				if got != want {
					t.Errorf("%s %s DNS servers: got %q want %q", mode, family, got, want)
				} else {
					t.Logf("PASS %s %s interface DNS=%q", mode, family, got)
				}
			}
			registration := query(fmt.Sprintf("(Get-DnsClient -InterfaceIndex %d).RegisterThisConnectionsAddress", iface.Index))
			if !strings.EqualFold(registration, "False") {
				t.Errorf("unexpected DNS registration setting: %q", registration)
			}
		})
	}
}

// Exercise the documented dynamic-session ownership contract with a unique,
// empty sublayer. No filter is installed: this cannot block runner traffic.
// Re-adding the same key in a new session proves removal on explicit close.
func TestNFWindowsWFPDynamicSession(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable elevated Windows runner")
	}
	key, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	for cycle := 0; cycle < 2; cycle++ {
		func() {
			var engine uintptr
			session := &winsys.FWPM_SESSION0{Flags: winsys.FWPM_SESSION_FLAG_DYNAMIC}
			if err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, session, unsafe.Pointer(&engine)); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := winsys.FwpmEngineClose0(engine); err != nil {
					t.Errorf("close WFP dynamic session: %v", err)
				}
			}()
			layer := winsys.FWPM_SUBLAYER0{}
			layer.SubLayerKey = key
			layer.DisplayData = winsys.CreateDisplayData("NF CI dynamic session", "empty non-filtering test sublayer")
			if err := winsys.FwpmSubLayerAdd0(engine, &layer, 0); err != nil {
				t.Fatalf("cycle %d add dynamic sublayer: %v", cycle, err)
			}
		}()
	}
	t.Log("PASS dynamic WFP sublayer removed on session close and key reusable")
}


// Test WFP enforcement without installing the product's global Strict Route
// policy. The block can match only this test executable, TCP, loopback and
// one ephemeral destination port. A second listener is a negative control.
func TestNFWindowsWFPScopedFilter(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires disposable elevated Windows runner")
	}
	// Use a separate process with the same executable identity, so the
	// client is independent of the listener's process and socket state.
	if address := os.Getenv("NF_WFP_PROBE_ADDRESS"); address != "" {
		conn, err := net.DialTimeout(os.Getenv("NF_WFP_PROBE_NETWORK"), address, 3*time.Second)
		if err == nil {
			conn.Close()
			os.Exit(0)
		}
		if errors.Is(err, windows.WSAEACCES) {
			os.Exit(37)
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(38)
	}
	for _, family := range []string{"4", "6"} {
		t.Run("IPv"+family, func(t *testing.T) {
			network, host, layerKey := "tcp4", "127.0.0.1", winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V4
			if family == "6" {
				network, host, layerKey = "tcp6", "::1", winsys.FWPM_LAYER_ALE_AUTH_CONNECT_V6
			}
			listen := func() net.Listener {
				t.Helper()
				l, err := net.Listen(network, net.JoinHostPort(host, "0"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { l.Close() })
				go func() {
					for {
						c, err := l.Accept()
						if err != nil {
							return
						}
						c.Close()
					}
				}()
				return l
			}
			target, control := listen(), listen()
			dial := func(l net.Listener) error {
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNFWindowsWFPScopedFilter$")
				cmd.Env = append(os.Environ(), "NF_WFP_PROBE_ADDRESS="+l.Addr().String(), "NF_WFP_PROBE_NETWORK="+network)
				out, err := cmd.CombinedOutput()
				if err == nil {
					return nil
				}
				if cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 37 {
					return windows.WSAEACCES
				}
				return fmt.Errorf("probe %s: %w: %s", l.Addr(), err, out)
			}
			for _, l := range []net.Listener{target, control} {
				if err := dial(l); err != nil {
					t.Fatalf("baseline loopback TCP: %v", err)
				}
			}
			func() {
				var engine uintptr
				session := &winsys.FWPM_SESSION0{Flags: winsys.FWPM_SESSION_FLAG_DYNAMIC}
				if err := winsys.FwpmEngineOpen0(nil, winsys.RPC_C_AUTHN_DEFAULT, nil, session, unsafe.Pointer(&engine)); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := winsys.FwpmEngineClose0(engine); err != nil {
						t.Errorf("close scoped WFP session: %v", err)
					}
				}()
				key, err := windows.GenerateGUID()
				if err != nil {
					t.Fatal(err)
				}
				layer := winsys.FWPM_SUBLAYER0{SubLayerKey: key, Weight: 65535}
				layer.DisplayData = winsys.CreateDisplayData("NF CI scoped filter", "test-only loopback TCP")
				if err := winsys.FwpmSubLayerAdd0(engine, &layer, 0); err != nil {
					t.Fatal(err)
				}
				appID, err := winsys.GetCurrentProcessAppID()
				if err != nil {
					t.Fatal(err)
				}
				defer winsys.FwpmFreeMemory0(unsafe.Pointer(&appID))
				ip6 := winsys.FWP_BYTE_ARRAY16{ByteArray16: netip.MustParseAddr("::1").As16()}
				remote := winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT32, Value: 0x7f000001}
				if family == "6" {
					remote = winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_BYTE_ARRAY16_TYPE, Value: uintptr(unsafe.Pointer(&ip6))}
				}
				conditions := []winsys.FWPM_FILTER_CONDITION0{
					{FieldKey: winsys.FWPM_CONDITION_ALE_APP_ID, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_BYTE_BLOB_TYPE, Value: uintptr(unsafe.Pointer(appID))}},
					{FieldKey: winsys.FWPM_CONDITION_IP_PROTOCOL, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT8, Value: 6}},
					{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_ADDRESS, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: remote},
					{FieldKey: winsys.FWPM_CONDITION_IP_REMOTE_PORT, MatchType: winsys.FWP_MATCH_EQUAL, ConditionValue: winsys.FWP_CONDITION_VALUE0{Type: winsys.FWP_UINT16, Value: uintptr(target.Addr().(*net.TCPAddr).Port)}},
				}
				filter := winsys.FWPM_FILTER0{
					SubLayerKey: key, LayerKey: layerKey,
					NumFilterConditions: uint32(len(conditions)), FilterCondition: &conditions[0],
					Weight: winsys.FWP_VALUE0{Type: winsys.FWP_UINT8, Value: 15},
				}
				filter.DisplayData = winsys.CreateDisplayData("NF CI block test tuple", "test application and one loopback port")
				filter.Action.Type = winsys.FWP_ACTION_BLOCK
				var id uint64
				err = winsys.FwpmFilterAdd0(engine, &filter, 0, &id)
				runtime.KeepAlive(ip6)
				runtime.KeepAlive(appID)
				runtime.KeepAlive(conditions)
				if err != nil {
					t.Fatal(err)
				}
				// Read back the actual filter registered with the Windows engine.
				// Use the documented API in the test only; do not change the
				// production binding or the filter's scope.
				getFilter := windows.NewLazySystemDLL("fwpuclnt.dll").NewProc("FwpmFilterGetById0")
				if err := getFilter.Find(); err != nil {
					t.Fatal(err)
				}
				var installed *winsys.FWPM_FILTER0
				status, _, _ := getFilter.Call(engine, uintptr(id), uintptr(unsafe.Pointer(&installed)))
				if status != 0 || installed == nil {
					t.Fatalf("read back WFP filter %d: status=%#x", id, status)
				}
				defer winsys.FwpmFreeMemory0(unsafe.Pointer(&installed))
				if installed.FilterId != id || installed.LayerKey != layerKey || installed.SubLayerKey != key ||
					installed.Action.Type != winsys.FWP_ACTION_BLOCK || installed.NumFilterConditions != uint32(len(conditions)) {
					t.Fatalf("installed filter mismatch: id=%d action=%#x conditions=%d", installed.FilterId, installed.Action.Type, installed.NumFilterConditions)
				}
				t.Logf("WFP readback: id=%d layer=%v action=%#x conditions=%d flags=%#x", installed.FilterId, installed.LayerKey, installed.Action.Type, installed.NumFilterConditions, installed.Flags)
				if err := dial(target); !errors.Is(err, windows.WSAEACCES) {
					t.Errorf("target must be denied with WSAEACCES, got %v", err)
				} else {
					t.Log("PASS WFP blocked only the selected test connection")
				}
				if err := dial(control); err != nil {
					t.Errorf("unmatched loopback control blocked: %v", err)
				}
			}()
			for _, l := range []net.Listener{target, control} {
				if err := dial(l); err != nil {
					t.Fatalf("TCP not restored after WFP session close: %v", err)
				}
			}
			t.Log("PASS loopback connectivity restored after dynamic filter cleanup")
		})
	}
}
