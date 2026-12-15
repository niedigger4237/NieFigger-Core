//go:build windows && with_gvisor && nf_windows_tun_integration

package include

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/json"
	"golang.org/x/sys/windows"
)

const nfTunTarget = "198.51.100.77"

// Only run on an explicitly opted-in disposable elevated Windows host.
// Narrow documentation-only host routes avoids redirecting runner control traffic.
func TestNFWindowsTunLifecycle(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires explicit opt-in and an elevated disposable Windows host")
	}
	for _, stack := range []string{"system", "gvisor", "mixed"} {
		t.Run(stack, func(t *testing.T) {
			for _, family := range []string{"4", "6"} {
				for cycle := 1; cycle <= 2; cycle++ {
					t.Run(fmt.Sprintf("IPv%s/%d", family, cycle), func(t *testing.T) { nfTestWindowsTunStack(t, stack, family) })
				}
			}
			t.Run("StrictRouteDualStack", func(t *testing.T) {
				for cycle := 1; cycle <= 2; cycle++ {
					t.Run(fmt.Sprint(cycle), func(t *testing.T) { nfTestWindowsStrictRouteDualStack(t, stack) })
				}
			})
		})
	}
}

// Exercise the production Strict Route startup on a narrow dual-stack TUN.
// Both address families are present and DNS hijack is disabled deliberately:
// the upstream implementation therefore adds permits, not host-wide blocks.
// Full Tunnel, IPv6 denial and native DNS leak prevention require a separate
// isolated VM with independent control connectivity.
func nfTestWindowsStrictRouteDualStack(t *testing.T, stack string) {
	t.Helper()
	const target4 = "198.51.100.77"
	const target6 = "2001:db8::77"
	const prefix4 = target4 + "/32"
	const prefix6 = target6 + "/128"
	prefixes := []string{prefix4, prefix6}
	for _, prefix := range prefixes {
		if existing := nfTunRouteAliases(t, prefix); existing != "" {
			t.Fatalf("test route already exists: %s: %s", prefix, existing)
		}
	}
	if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
		t.Fatal(err)
	}
	before := nfWindowsNetworkState(t)
	defer func() {
		if after := nfWindowsNetworkState(t); after != before {
			t.Errorf("network state changed: before=%s after=%s", before, after)
		}
	}()
	name := fmt.Sprintf("NF-Strict-%d-%s", os.Getpid(), stack)
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("test adapter already exists")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	const payload = "nf-strict-route-fixture"
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, payload)
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}
	defer server.Close()
	go server.Serve(listener)

	config := fmt.Sprintf(`{
	  "log":{"level":"debug"},
	  "inbounds":[{"type":"tun","tag":"tun","interface_name":%q,
	    "address":["172.29.254.1/30","fd42:29:254::1/126"],"mtu":1400,"stack":%q,
	    "auto_route":true,"strict_route":true,"dns_mode":"disabled",
	    "route_address":[%q,%q]}],
	  "outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
	  "route":{"auto_detect_interface":true,"rules":[
	    {"inbound":["tun"],"ip_cidr":[%q,%q],"action":"route","outbound":"local","override_address":"127.0.0.1"}
	  ],"final":"local"}
	}`, name, stack, prefix4, prefix6, prefix4, prefix6)
	ctx := Context(t.Context())
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	var verifyWFPRemoval func() error
	defer func() {
		if err := instance.Close(); err != nil {
			t.Errorf("close strict route core: %v", err)
		}
		if verifyWFPRemoval != nil {
			if err := verifyWFPRemoval(); err != nil {
				t.Errorf("Strict Route WFP cleanup: %v", err)
			} else {
				t.Log("PASS production Strict Route filters and sublayer removed")
			}
		}
		if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
			t.Error(err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			aliases4, aliases6 := nfTunRouteAliases(t, prefix4), nfTunRouteAliases(t, prefix6)
			_, ifaceErr := net.InterfaceByName(name)
			if aliases4 == "" && aliases6 == "" && ifaceErr != nil {
				t.Log("PASS Strict Route adapter and both narrow routes removed")
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("Strict Route cleanup incomplete: IPv4=%q IPv6=%q interface error=%v", aliases4, aliases6, ifaceErr)
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	verifyWFPRemoval, err = tun.NFTestReadStrictRouteFilters(uint32(iface.Index))
	if err != nil {
		t.Fatal(err)
	}
	t.Log("PASS production Strict Route four WFP permits, app ID, interface index, weights and sublayer verified")
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"172.29.254.1/30", "fd42:29:254::1/126"} {
		found := false
		for _, addr := range addrs {
			if addr.String() == expected {
				found = true
			}
		}
		if !found {
			t.Fatalf("Strict Route address %s missing: %v", expected, addrs)
		}
	}
	for i, prefix := range prefixes {
		if aliases := nfTunRouteAliases(t, prefix); !strings.EqualFold(aliases, name) {
			t.Fatalf("Strict Route fixture route not exclusively on Wintun: %s: %q", prefix, aliases)
		}
		nfCheckRoute(t, iface.Index, prefix, []string{"198.51.100.76/31", "2001:db8::76/127"}[i])
	}
	// A different executable is not covered by the core's ALE_APP_ID permit.
	// Use a literal address and disable curl proxy discovery for the local fixture.
	curl, err := exec.LookPath("curl.exe")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{target4, target6} {
		t.Run(target, func(t *testing.T) {
			probeCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			url := "http://" + net.JoinHostPort(target, fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)) + "/strict"
			out, err := exec.CommandContext(probeCtx, curl, "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "10", url).CombinedOutput()
			if err != nil || string(out) != payload {
				nfTCPDiagnostics(t)
				t.Fatalf("external executable Strict Route HTTP: %v %q", err, out)
			}
			nfHalfClose(t, target)
			t.Logf("PASS production Strict Route dual-stack routed TCP to %s", target)
		})
	}
}

func nfTunRouteAliases(t *testing.T, prefix string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference = 'Stop'; Get-NetRoute | Where-Object DestinationPrefix -eq '"+prefix+"' | Select-Object -ExpandProperty InterfaceAlias")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("query test route: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func nfTestWindowsTunStack(t *testing.T, stack, family string) {
	t.Helper()
	target, addr, prefix, include, exclude := nfTunTarget, "172.29.254.1/30", "198.51.100.77/32", "198.51.100.76/31", "198.51.100.76/32"
	if family == "6" {
		target, addr, prefix, include, exclude = "2001:db8::77", "fd42:29:254::1/126", "2001:db8::77/128", "2001:db8::76/127", "2001:db8::76/128"
	}
	if existing := nfTunRouteAliases(t, prefix); existing != "" {
		t.Fatalf("test route already exists: %s", existing)
	}
	before := nfWindowsNetworkState(t)
	defer func() {
		if after := nfWindowsNetworkState(t); after != before {
			t.Errorf("network state changed: before=%s after=%s", before, after)
		}
	}()
	name := fmt.Sprintf("NF-CI-%d-%s", os.Getpid(), stack)
	if _, err := net.InterfaceByName(name); err == nil {
		t.Fatal("test adapter already exists")
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}), ReadHeaderTimeout: 5 * time.Second}
	defer httpServer.Close()
	go httpServer.Serve(listener)

	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := udp.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteToUDP(buf[:n], addr)
		}
	}()

	// Use a private loopback DNS upstream; no external resolver or changes
	// to the runner's native DNS settings are needed.
	dnsListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dnsListener.Close()
	var dnsQueries atomic.Int32
	dnsReady := make(chan struct{})
	dnsDone := make(chan error, 1)
	dnsServer := &mDNS.Server{
		PacketConn: dnsListener,
		NotifyStartedFunc: func() { close(dnsReady) },
		Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, req *mDNS.Msg) {
			reply := new(mDNS.Msg)
			reply.SetReply(req)
			if len(req.Question) != 1 || !strings.HasSuffix(strings.ToLower(req.Question[0].Name), ".nf-wintun.invalid.") {
				reply.Rcode = mDNS.RcodeRefused
			} else {
				q := req.Question[0]
				hdr := mDNS.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: mDNS.ClassINET, Ttl: 60}
				switch q.Qtype {
				case mDNS.TypeA:
					reply.Answer = []mDNS.RR{&mDNS.A{Hdr: hdr, A: net.IPv4(192, 0, 2, 42)}}
					dnsQueries.Add(1)
				case mDNS.TypeAAAA:
					reply.Answer = []mDNS.RR{&mDNS.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::42")}}
					dnsQueries.Add(1)
				default:
					reply.Rcode = mDNS.RcodeNotImplemented
				}
			}
			_ = w.WriteMsg(reply)
		}),
	}
	go func() { dnsDone <- dnsServer.ActivateAndServe() }()
	select {
	case <-dnsReady:
	case err := <-dnsDone:
		t.Fatalf("start DNS fixture: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("DNS fixture did not start")
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := dnsServer.ShutdownContext(ctx); err != nil {
			t.Errorf("stop DNS fixture: %v", err)
		}
	}()
	config := fmt.Sprintf(`{
	  "log": {"level":"debug"},
	  "inbounds": [{"type":"tun","tag":"tun","interface_name":%q,
	    "address":[%q],"mtu":1400,"stack":%q,
	    "auto_route":true,"strict_route":false,"dns_mode":"disabled",
	    "route_address":[%q],"route_exclude_address":[%q]}],
	  "dns":{"servers":[{"type":"udp","tag":"fixture","server":"127.0.0.1","server_port":%d,"detour":"local"}],"final":"fixture","disable_cache":true},
	  "outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
	  "route":{"auto_detect_interface":true,"rules":[
	    {"inbound":["tun"],"ip_cidr":[%q],"port":[53],"action":"hijack-dns"},
	    {"inbound":["tun"],"ip_cidr":[%q],"action":"route","outbound":"local","override_address":"127.0.0.1"}
	  ],"final":"local"}
	}`, name, addr, stack, include, exclude, dnsListener.LocalAddr().(*net.UDPAddr).Port, prefix, prefix)
	ctx := Context(t.Context())
	var opts option.Options
	if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
		t.Fatal(err)
	}
	instance, err := box.New(box.Options{Context: ctx, Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	// Close before checking the interface/route, even on a failed traffic test.
	defer func() {
		if err := instance.Close(); err != nil {
			t.Errorf("close core: %v", err)
		}
		deadline := time.Now().Add(20 * time.Second)
		for {
			aliases := nfTunRouteAliases(t, prefix)
			_, ifaceErr := net.InterfaceByName(name)
			if aliases == "" && ifaceErr != nil {
				t.Log("PASS adapter and test route removed")
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("cleanup incomplete: route aliases=%q interface error=%v", aliases, ifaceErr)
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
	}()
	if err := instance.Start(); err != nil {
		t.Fatal(err)
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	// net.Interface.MTU on Windows reports the link/adapter MTU, not
	// the per-address-family network-layer MTU configured by sing-tun.

	t.Logf("adapter MTU=%d; checking IPv%s network-layer MTU", iface.MTU, family)
	queryCtx, cancelQuery := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelQuery()
	query := fmt.Sprintf("$ErrorActionPreference = 'Stop'; (Get-NetIPInterface -InterfaceIndex %d -AddressFamily IPv%s).NlMtu", iface.Index, family)
	out, err := exec.CommandContext(queryCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query).CombinedOutput()
	if err != nil {
		t.Fatalf("query IPv%s MTU: %v: %s", family, err, out)
	}
	if mtu := strings.TrimSpace(string(out)); mtu != "1400" {
		t.Fatalf("unexpected IPv%s network-layer MTU %q; adapter MTU=%d", family, mtu, iface.MTU)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	foundAddress := false
	for _, actual := range addrs {
		if actual.String() == addr {
			foundAddress = true
		}
	}
	if !foundAddress {
		t.Fatalf("configured TUN IPv%s address missing: %v", family, addrs)
	}
	t.Logf("PASS IPv%s network-layer MTU 1400 and configured address", family)
	if aliases := nfTunRouteAliases(t, prefix); !strings.EqualFold(aliases, name) {
		t.Fatalf("test route not exclusively on Wintun: %q", aliases)
	}
	t.Logf("PASS Wintun adapter %s and narrow route", name)

	if aliases := nfTunRouteAliases(t, exclude); aliases != "" {
		t.Fatalf("excluded route present: %s", aliases)
	}
	nfCheckRoute(t, iface.Index, prefix, include)
	if os.Getenv("NF_WINDOWS_TUN_FIREWALL_DIAGNOSTIC") == "1" && stack != "gvisor" {
		nfScopedTunFirewall(t, name, addr, family)
	}
	t.Run("HTTP", func(t *testing.T) {
		transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
		defer transport.CloseIdleConnections()
		client := &http.Client{Transport: transport, Timeout: 12 * time.Second}
		for i := 0; i < 3; i++ {
			token := fmt.Sprintf("/nf-tun-%s-%d", stack, i)
			url := "http://" + net.JoinHostPort(target, fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)) + token
			response, err := client.Get(url)
			if err != nil {
				nfTCPDiagnostics(t)
				t.Fatal(err)
			}
			body, readErr := io.ReadAll(response.Body)
			response.Body.Close()
			if readErr != nil || response.StatusCode != 200 || string(body) != token {
				t.Fatalf("unexpected TCP payload: %d %q %v", response.StatusCode, body, readErr)
			}
		}
		t.Log("PASS direct OS TCP via Wintun")

	})
	t.Run("UDP", func(t *testing.T) {
		conn, err := net.DialTimeout("udp"+family, net.JoinHostPort(target, fmt.Sprint(udp.LocalAddr().(*net.UDPAddr).Port)), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		for i := 0; i < 3; i++ {
			payload := []byte(fmt.Sprintf("nf-tun-udp-%s-%d", stack, i))
			if err := conn.SetDeadline(time.Now().Add(12 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if i == 2 {
				payload = bytes.Repeat([]byte{0xa5}, map[string]int{"4": 1372, "6": 1352}[family])
			}
			if _, err := conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			reply := make([]byte, 2048)
			n, err := conn.Read(reply)
			if err != nil || !bytes.Equal(reply[:n], payload) {
				t.Fatalf("UDP echo failed: %q %v", reply[:n], err)
			}
		}
		t.Log("PASS direct OS UDP via Wintun")
	})
	t.Run("HalfClose", func(t *testing.T) { nfHalfClose(t, target) })
	t.Run("WFP", func(t *testing.T) {
		port := uint16(listener.Addr().(*net.TCPAddr).Port)
		destination := net.JoinHostPort(target, fmt.Sprint(port))
		dial := func() error {
			c, err := net.DialTimeout("tcp"+family, destination, 4*time.Second)
			if err == nil {
				c.Close()
			}
			return err
		}
		if err := dial(); err != nil {
			t.Fatalf("baseline routed TCP: %v", err)
		}
		func() {
			closeFilter, err := tun.NFTestBlockRoutedTCP(netip.MustParseAddr(target), port)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := closeFilter(); err != nil {
					t.Errorf("close WFP test session: %v", err)
				}
			}()
			if err := dial(); !errors.Is(err, windows.WSAEACCES) {
				t.Errorf("routed TCP must be denied by WFP with WSAEACCES, got %v", err)
			} else {
				t.Log("PASS WFP denied scoped routed TCP")
			}
			// A different port must remain reachable while the filter is active.
			nfHalfClose(t, target)
		}()
		if err := dial(); err != nil {
			t.Fatalf("routed TCP not restored after closing WFP session: %v", err)
		}
		t.Log("PASS routed TCP restored after scoped WFP session close")
	})
	t.Run("WFPOwnerExit", func(t *testing.T) {
		nfTestWindowsWFPOwnerExit(t, target, family, uint16(listener.Addr().(*net.TCPAddr).Port))
	})
	t.Run("DNS", func(t *testing.T) { nfTestWindowsTunDNS(t, target, &dnsQueries) })
	t.Run("ScopedDNSWFP", func(t *testing.T) { nfTestWindowsScopedDNSWFP(t, target, &dnsQueries) })
}

// The same stable-path test executable owns the scoped filter in a separate
// process. Kill that process without closing the dynamic WFP session and
// require that Windows restores the matching connection automatically.
// No production Strict Route rules, default routes or firewall policy changes.
func TestNFWindowsWFPFilterOwner(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires explicit opt-in and an elevated disposable Windows host")
	}
	fixture := os.Getenv("NF_WFP_OWNER_FIXTURE")
	ready := os.Getenv("NF_WFP_OWNER_READY")
	if fixture == "" || ready == "" {
		t.Skip("child process of WFPOwnerExit only")
	}
	dst, err := netip.ParseAddrPort(fixture)
	if err != nil {
		t.Fatal(err)
	}
	closeFilter, err := tun.NFTestBlockRoutedTCP(dst.Addr(), dst.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := closeFilter(); err != nil {
			t.Errorf("close child WFP session: %v", err)
		}
	}()
	if err := os.WriteFile(ready, []byte("ready"), 0600); err != nil {
		t.Fatal(err)
	}
	// Parent keeps stdin open until after terminating this process.
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func nfTestWindowsWFPOwnerExit(t *testing.T, target, family string, port uint16) {
	t.Helper()
	dst := netip.AddrPortFrom(netip.MustParseAddr(target), port)
	dial := func() error {
		conn, err := net.DialTimeout("tcp"+family, dst.String(), 4*time.Second)
		if err == nil {
			conn.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("baseline routed TCP: %v", err)
	}
	ready := t.TempDir() + "\\ready"
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNFWindowsWFPFilterOwner$")
	cmd.Env = append(os.Environ(), "NF_WFP_OWNER_FIXTURE="+dst.String(), "NF_WFP_OWNER_READY="+ready)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			<-done
		}
	}()
	for {
		b, err := os.ReadFile(ready)
		if err == nil && string(b) == "ready" {
			break
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			waited = true
			t.Fatalf("WFP owner exited before readiness: %v", err)
		case <-ctx.Done():
			t.Fatal("WFP owner readiness timeout")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := dial(); !errors.Is(err, windows.WSAEACCES) {
		t.Fatalf("child-owned filter must deny matching routed TCP with WSAEACCES, got %v", err)
	}
	t.Log("PASS child-owned WFP filter denied scoped routed TCP")
	nfHalfClose(t, target)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatalf("terminate WFP owner: %v", err)
	}
	err = <-done
	waited = true
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || ctx.Err() != nil {
		t.Fatalf("expected abnormal owner exit: %v (context: %v)", err, ctx.Err())
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		err := dial()
		if err == nil {
			t.Log("PASS routed TCP restored after WFP owner termination")
			return
		}
		if !errors.Is(err, windows.WSAEACCES) || time.Now().After(deadline) {
			t.Fatalf("routed TCP not restored after WFP owner termination: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func nfCheckRoute(t *testing.T, index int, prefix, include string) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	script := fmt.Sprintf(`$ErrorActionPreference='Stop'
 $routes=Get-NetRoute -InterfaceIndex %d
 $r=@($routes | Where-Object DestinationPrefix -eq '%s')
 if ($r.Count -ne 1 -or $r[0].RouteMetric -ne 0 -or ($routes | Where-Object DestinationPrefix -in @('%s','0.0.0.0/0','::/0'))) {throw ($routes | Out-String)}`, index, prefix, include)
	if out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput(); err != nil {
		t.Fatalf("route metric/scope: %v %s", err, out)
	}
}

func nfTCPDiagnostics(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf(`Get-NetTCPConnection -OwningProcess %d | Format-Table LocalAddress,LocalPort,RemoteAddress,RemotePort,State
 Get-NetFirewallRule -DisplayName 'sing-tun*' | Format-Table Enabled,Action,Direction,Profile`, os.Getpid())).CombinedOutput()
	t.Logf("TCP diagnostics: %v %s", err, out)
}

func nfHalfClose(t *testing.T, target string) {
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	deadline := time.Now().Add(12 * time.Second)
	if err := l.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var clients []*net.TCPConn
	for i := 0; i < 3; i++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(target, fmt.Sprint(l.Addr().(*net.TCPAddr).Port)), 4*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		client := c.(*net.TCPConn)
		clients = append(clients, client)
		if err := client.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range clients {
		if err := c.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	for range clients {
		peer, err := l.AcceptTCP()
		if err != nil {
			t.Fatal(err)
		}
		defer peer.Close()
		if err := peer.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(io.LimitReader(peer, 2))
		if err != nil || len(b) != 1 {
			t.Fatalf("backend EOF %x %v", b, err)
		}
		if _, err = peer.Write(b); err != nil {
			t.Fatal(err)
		}
		if err = peer.CloseWrite(); err != nil {
			t.Fatal(err)
		}
	}
	for i, c := range clients {
		b, err := io.ReadAll(io.LimitReader(c, 2))
		if err != nil || !bytes.Equal(b, []byte{byte(i)}) {
			t.Fatalf("reply after FIN %x %v", b, err)
		}
	}
}

// Compare stable fields only. Route age and lifetimes change during the test.
func nfWindowsNetworkState(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	script := `$ErrorActionPreference='Stop'
 Get-NetIPInterface | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object {
 "$($_.InterfaceIndex) $($_.AddressFamily) $($_.WeakHostSend) $($_.InterfaceMetric) $($_.AutomaticMetric)"
 }
 Get-NetRoute | Where-Object DestinationPrefix -in @('0.0.0.0/0','::/0') | Sort-Object InterfaceIndex,DestinationPrefix,NextHop | ForEach-Object {
 "$($_.InterfaceIndex) $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)"
 }`
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Fatalf("snapshot: %v %s", err, out)
	}
	return string(out)
}

// Temporary diagnostic exception for the test executable and synthetic TUN
// peer only. Never change the host's firewall profile or default policy.
func nfScopedTunFirewall(t *testing.T, name, cidr, family string) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	local, _, err := net.ParseCIDR(cidr)
	if err != nil {
		t.Fatal(err)
	}
	remote := "172.29.254.2"
	if family == "6" {
		remote = "fd42:29:254::2"
	}
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", "''") + "'" }
	ruleName := fmt.Sprintf("NF-CI-scoped-%d-%s-%s", os.Getpid(), name, family)
	run := func(script string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+script).CombinedOutput()
	}
	// Register cleanup before creating the rule, including partial failure.
	t.Cleanup(func() {
		out, err := run("$rule = Get-NetFirewallRule -PolicyStore PersistentStore -ErrorAction Stop | Where-Object Name -eq "+quote(ruleName)+"; if ($rule) { $rule | Remove-NetFirewallRule -ErrorAction Stop }")
		if err != nil {
			t.Errorf("remove diagnostic firewall rule: %v %s", err, out)
		}
	})
	script := "New-NetFirewallRule -Name "+quote(ruleName)+" -DisplayName "+quote(ruleName)+
		" -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -Program "+quote(executable)+
		" -LocalAddress "+quote(local.String())+" -RemoteAddress "+quote(remote)+
		" | Out-Null; Get-NetFirewallRule -PolicyStore ActiveStore -Name "+quote(ruleName)+
		" | Format-List Name,Enabled,Action,Direction,Profile,PrimaryStatus"
	out, err := run(script)
	if err != nil {
		t.Fatalf("scoped firewall diagnostic rule (program=%q local=%s remote=%s): %v %s", executable, local, remote, err, out)
	}
	t.Logf("scoped firewall diagnostic: %s", out)
}


// Query the documentation-only address routed through Wintun, not the
// loopback fixture. The upstream count proves DNS went through the router.
func nfTestWindowsTunDNS(t *testing.T, target string, count *atomic.Int32) {
	t.Helper()
	before := count.Load()
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			for _, qtype := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
				name := fmt.Sprintf("%s-%d.nf-wintun.invalid.", network, qtype)
				req := new(mDNS.Msg)
				req.SetQuestion(name, qtype)
				client := &mDNS.Client{Net: network, Timeout: 8 * time.Second}
				reply, _, err := client.Exchange(req, net.JoinHostPort(target, "53"))
				if err != nil {
					t.Fatalf("DNS %s type %d: %v", network, qtype, err)
				}
				if reply == nil || !reply.Response || reply.Id != req.Id || reply.Rcode != mDNS.RcodeSuccess ||
					len(reply.Question) != 1 || reply.Question[0] != req.Question[0] || len(reply.Answer) != 1 {
					t.Fatalf("unexpected DNS reply: %v", reply)
				}
				switch rr := reply.Answer[0].(type) {
				case *mDNS.A:
					if qtype != mDNS.TypeA || rr.Hdr.Name != name || !rr.A.Equal(net.IPv4(192, 0, 2, 42)) {
						t.Fatalf("unexpected A response: %v", rr)
					}
				case *mDNS.AAAA:
					if qtype != mDNS.TypeAAAA || rr.Hdr.Name != name || !rr.AAAA.Equal(net.ParseIP("2001:db8::42")) {
						t.Fatalf("unexpected AAAA response: %v", rr)
					}
				default:
					t.Fatalf("unexpected DNS answer: %v", rr)
				}
			}
			t.Logf("PASS DNS %s A/AAAA via Wintun %s", network, target)
		})
	}
	if got := count.Load() - before; got < 4 {
		t.Errorf("expected at least four loopback upstream DNS requests, got %d", got)
	}
}

// Verify real ALE enforcement for DNS without touching the runner's DNS or
// installing the production host-wide Strict Route policy. Both transports
// share the same private upstream; a denial must never reach that upstream.
func nfTestWindowsScopedDNSWFP(t *testing.T, target string, count *atomic.Int32) {
	t.Helper()
	exchange := func(network, phase string, qtype uint16) (*mDNS.Msg, *mDNS.Msg, error) {
		req := new(mDNS.Msg)
		req.SetQuestion(fmt.Sprintf("wfp-%s-%s-%d.nf-wintun.invalid.", network, phase, qtype), qtype)
		client := &mDNS.Client{Net: network, Timeout: 8 * time.Second}
		reply, _, err := client.Exchange(req, net.JoinHostPort(target, "53"))
		return req, reply, err
	}
	allow := func(t *testing.T, network, phase string, qtype uint16) {
		t.Helper()
		before := count.Load()
		req, reply, err := exchange(network, phase, qtype)
		if err != nil || reply == nil || !reply.Response || reply.Id != req.Id ||
			reply.Rcode != mDNS.RcodeSuccess || len(reply.Question) != 1 ||
			reply.Question[0] != req.Question[0] || len(reply.Answer) != 1 {
			t.Fatalf("DNS %s %s type %d: reply=%v error=%v", network, phase, qtype, reply, err)
		}
		switch answer := reply.Answer[0].(type) {
		case *mDNS.A:
			if qtype != mDNS.TypeA || answer.Hdr.Name != req.Question[0].Name || !answer.A.Equal(net.IPv4(192, 0, 2, 42)) {
				t.Fatalf("unexpected A response: %v", answer)
			}
		case *mDNS.AAAA:
			if qtype != mDNS.TypeAAAA || answer.Hdr.Name != req.Question[0].Name || !answer.AAAA.Equal(net.ParseIP("2001:db8::42")) {
				t.Fatalf("unexpected AAAA response: %v", answer)
			}
		default:
			t.Fatalf("unexpected answer: %v", answer)
		}
		if got := count.Load() - before; got != 1 {
			t.Fatalf("DNS %s %s upstream count: got %d, want 1", network, phase, got)
		}
	}
	for _, tc := range []struct {
		network  string
		control  string
		protocol uint8
	}{
		{"udp", "tcp", 17},
		{"tcp", "udp", 6},
	} {
		t.Run(tc.network, func(t *testing.T) {
			for _, qtype := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
				allow(t, tc.network, "baseline", qtype)
				allow(t, tc.control, "control-before-"+tc.network, qtype)
			}
			for _, qtype := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
				func() {
					closeFilter, filterID, err := tun.NFTestBlockRoutedDNS(netip.MustParseAddr(target), tc.protocol)
					if err != nil {
						t.Fatal(err)
					}
					defer func() {
						if err := closeFilter(); err != nil {
							t.Errorf("close scoped DNS WFP session: %v", err)
						}
					}()
					before := count.Load()
					_, reply, err := exchange(tc.network, "blocked", qtype)
					denied := errors.Is(err, windows.WSAEACCES)
					if tc.network == "udp" {
						var netErr net.Error
						denied = denied || (errors.As(err, &netErr) && netErr.Timeout())
						if eventErr := tun.NFTestWaitClassifyDrop(filterID); eventErr != nil {
							t.Errorf("UDP DNS type %d: no verified WFP denial for filter %d: %v", qtype, filterID, eventErr)
						} else {
							t.Logf("PASS UDP DNS type %d WFP CLASSIFY_DROP filter=%d", qtype, filterID)
						}
					}
					if reply != nil || !denied {
						t.Errorf("DNS %s type %d unexpected denial result: reply=%v error=%v", tc.network, qtype, reply, err)
					}
					if got := count.Load() - before; got != 0 {
						t.Errorf("blocked DNS reached upstream: %d requests", got)
					}
					allow(t, tc.control, "control-during-"+tc.network, qtype)
				}()
			}
			for _, qtype := range []uint16{mDNS.TypeA, mDNS.TypeAAAA} {
				allow(t, tc.network, "restored", qtype)
			}
			if !t.Failed() {
				t.Logf("PASS scoped WFP DNS %s denied A/AAAA without upstream traffic; other transport and restoration verified", tc.network)
			}
		})
	}
}


// Manual, destructive-to-connectivity integration test. NEVER run this on a
// workstation or on a runner whose control connection depends on guest IP.
func TestNFWindowsStrictRouteIsolatedIPv6(t *testing.T) {
	if os.Getenv("NF_WINDOWS_ISOLATED_VM_TEST") != "I_HAVE_INDEPENDENT_CONSOLE_AND_SNAPSHOT" {
		t.Skip("requires isolated disposable VM, independent console and snapshot")
	}
	if os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("CI") != "" {
		t.Fatal("global Strict Route test is forbidden in CI")
	}
	const peer = "http://[2001:db8::77]:18080/"
	const marker = "nf-isolated-ipv6-fixture"
	curl, err := exec.LookPath("curl.exe")
	if err != nil {
		t.Fatal(err)
	}
	probe := func(t *testing.T, url string) ([]byte, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, curl, "--noproxy", "*", "--fail", "--silent", "--show-error", "--connect-timeout", "4", "--max-time", "6", url).CombinedOutput()
	}
	requirePeer := func(t *testing.T) {
		t.Helper()
		out, err := probe(t, peer)
		if err != nil || string(out) != marker {
			t.Fatalf("isolated IPv6 peer must be reachable from curl before/after policy: %v %q", err, out)
		}
	}
	for _, stack := range []string{"system", "gvisor", "mixed"} {
		t.Run(stack, func(t *testing.T) {
			const prefix = "198.51.100.77/32"
			requirePeer(t)
			if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
				t.Fatal(err)
			}
			if existing := nfTunRouteAliases(t, prefix); existing != "" {
				t.Fatalf("fixture route already exists: %q", existing)
			}
			before := nfWindowsNetworkState(t)
			defer func() {
				if after := nfWindowsNetworkState(t); after != before {
					t.Errorf("network state changed: before=%s after=%s", before, after)
				}
			}()
			name := fmt.Sprintf("NF-IPv6-Isolated-%d-%s", os.Getpid(), stack)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			server := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "nf-ipv4-tun-fixture")
				}),
				ReadHeaderTimeout: 5 * time.Second,
			}
			defer server.Close()
			go server.Serve(listener)
			config := fmt.Sprintf(`{
			  "log":{"level":"debug"},
			  "inbounds":[{"type":"tun","tag":"tun","interface_name":%q,
			    "address":["172.29.254.1/30"],"mtu":1400,"stack":%q,
			    "auto_route":true,"strict_route":true,"dns_mode":"disabled",
			    "route_address":[%q]}],
			  "outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
			  "route":{"auto_detect_interface":true,"rules":[
			    {"inbound":["tun"],"ip_cidr":[%q],"action":"route","outbound":"local","override_address":"127.0.0.1"}
			  ],"final":"local"}
			}`, name, stack, prefix, prefix)
			ctx := Context(t.Context())
			var opts option.Options
			if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			var verifyRemoval func() error
			defer func() {
				if err := instance.Close(); err != nil {
					t.Errorf("close core: %v", err)
				}
				if verifyRemoval != nil {
					if err := verifyRemoval(); err != nil {
						t.Error(err)
					} else {
						t.Log("PASS isolated production IPv6 policy removed")
					}
				}
				if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
					t.Error(err)
				}
				deadline := time.Now().Add(20 * time.Second)
				for {
					_, ifaceErr := net.InterfaceByName(name)
					if nfTunRouteAliases(t, prefix) == "" && ifaceErr != nil {
						break
					}
					if time.Now().After(deadline) {
						t.Error("IPv4 TUN adapter/route retained")
						break
					}
					time.Sleep(500 * time.Millisecond)
				}
				requirePeer(t)
				t.Log("PASS isolated IPv6 peer reachable after close")
			}()
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			blockID, cleanup, err := tun.NFTestReadIPv6LeakPolicy(uint32(iface.Index))
			if err != nil {
				t.Fatal(err)
			}
			verifyRemoval = cleanup
			t.Log("PASS production IPv6 block, core exemption and NDP exceptions verified")
			out, err := probe(t, peer)
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
				t.Fatalf("external IPv6 TCP must fail to connect: %v %q", err, out)
			}
			if err := tun.NFTestWaitClassifyDrop(blockID); err != nil {
				t.Fatal(err)
			}
			t.Logf("PASS production IPv6 CLASSIFY_DROP filter=%d", blockID)
			// Same executable identity as core: upstream IPv6 must remain usable.
			transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 6 * time.Second}
			resp, err := client.Get(peer)
			if err != nil {
				t.Fatalf("core IPv6 exemption: %v", err)
			}
			body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != marker {
				t.Fatalf("core IPv6 exemption response: %v %q", err, body)
			}
			t.Log("PASS core executable IPv6 exemption")
			url := "http://" + net.JoinHostPort("198.51.100.77", fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)) + "/"
			out, err = probe(t, url)
			if err != nil || string(out) != "nf-ipv4-tun-fixture" {
				t.Fatalf("IPv4 TUN must remain functional: %v %q", err, out)
			}
			t.Log("PASS IPv4 TUN remains functional under production IPv6 block")
		})
	}
}


// The child is copied to a unique executable path so it is never covered by
// the core's application permit. Only the fixed isolated fixture is accepted.
func TestNFWindowsIsolatedDNSProbe(t *testing.T) {
	target := os.Getenv("NF_ISOLATED_DNS_TARGET")
	if target == "" {
		t.Skip("internal isolated DNS probe")
	}
	if os.Getenv("NF_WINDOWS_ISOLATED_VM_TEST") != "I_HAVE_INDEPENDENT_CONSOLE_AND_SNAPSHOT" ||
		os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != "" {
		t.Fatal("isolated probe forbidden")
	}
	if target != "192.0.2.53" && target != "2001:db8::53" &&
		target != "198.51.100.77" && target != "2001:db8:1::77" {
		t.Fatal("invalid isolated DNS destination")
	}
	network := os.Getenv("NF_ISOLATED_DNS_NETWORK")
	if network != "tcp" && network != "udp" {
		t.Fatal("invalid isolated DNS transport")
	}
	req := new(mDNS.Msg)
	req.SetQuestion("probe.nf-isolated.invalid.", mDNS.TypeA)
	client := &mDNS.Client{Net: network, Timeout: 4 * time.Second}
	reply, _, err := client.Exchange(req, net.JoinHostPort(target, "53"))
	if errors.Is(err, windows.WSAEACCES) {
		os.Exit(37)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		os.Exit(38)
	}
	if err != nil || reply == nil || !reply.Response || reply.Id != req.Id ||
		reply.Rcode != mDNS.RcodeSuccess || len(reply.Question) != 1 ||
		reply.Question[0] != req.Question[0] || len(reply.Answer) != 1 {
		t.Fatalf("invalid probe response: %v %v", reply, err)
	}
	answer, ok := reply.Answer[0].(*mDNS.A)
	if !ok || answer.Hdr.Name != req.Question[0].Name {
		t.Fatal("invalid A record")
	}
	fmt.Printf("NF_DNS_ANSWER=%s\n", answer.A)
	os.Exit(0)
}

// Manual isolated VM only. The peer DNS servers are directly on-link, while
// the synthetic HTTP/DNS destinations require a default route via Wintun.
func TestNFWindowsStrictRouteIsolatedFullTunnelDNS(t *testing.T) {
	if os.Getenv("NF_WINDOWS_ISOLATED_VM_TEST") != "I_HAVE_INDEPENDENT_CONSOLE_AND_SNAPSHOT" {
		t.Skip("requires isolated disposable VM, independent console and snapshot")
	}
	if os.Getenv("GITHUB_ACTIONS") != "" || os.Getenv("CI") != "" {
		t.Fatal("global Strict Route / full tunnel test is forbidden in CI")
	}
	curl, err := exec.LookPath("curl.exe")
	if err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, stack := range []string{"system", "gvisor", "mixed"} {
		t.Run(stack, func(t *testing.T) {
			if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
				t.Fatal(err)
			}
			// Require an isolated fixture with no pre-existing default routes.
			// Never redirect the control connection of a networked runner.
			for _, prefix := range []string{"0.0.0.0/0", "::/0", "198.51.100.77/32", "2001:db8:1::77/128"} {
				if routes := nfTunRouteAliases(t, prefix); routes != "" {
					t.Fatalf("unexpected pre-existing route %s: %s", prefix, routes)
				}
			}
			before := nfWindowsNetworkState(t)
			defer func() {
				if after := nfWindowsNetworkState(t); after != before {
					t.Errorf("network state changed: before=%s after=%s", before, after)
				}
			}()
			type probe struct {
				path, peer, target, network, filter string
				protocol uint8
			}
			var probes []probe
			binary, err := os.ReadFile(executable)
			if err != nil {
				t.Fatal(err)
			}
			for _, family := range []string{"ipv4", "ipv6"} {
				for _, network := range []string{"tcp", "udp"} {
					p := probe{path: t.TempDir() + "\\dns-probe.exe", network: network, protocol: 6, filter: "block "+family+" dns"}
					if network == "udp" {
						p.protocol = 17
					}
					if family == "ipv4" {
						p.peer, p.target = "192.0.2.53", "198.51.100.77"
					} else {
						p.peer, p.target = "2001:db8::53", "2001:db8:1::77"
					}
					if err := os.WriteFile(p.path, binary, 0700); err != nil {
						t.Fatal(err)
					}
					probes = append(probes, p)
				}
			}
			runProbe := func(p probe, target string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, p.path, "-test.run=^TestNFWindowsIsolatedDNSProbe$", "-test.timeout=10s")
				cmd.Env = append(os.Environ(), "NF_ISOLATED_DNS_TARGET="+target, "NF_ISOLATED_DNS_NETWORK="+p.network)
				return cmd.CombinedOutput()
			}
			requireAnswer := func(p probe, target, answer string) {
				t.Helper()
				out, err := runProbe(p, target)
				if err != nil || !strings.Contains(string(out), "NF_DNS_ANSWER="+answer+"\n") {
					t.Fatalf("DNS %s %s expected %s: %v %q", p.network, target, answer, err, out)
				}
			}
			for _, p := range probes {
				requireAnswer(p, p.peer, "192.0.2.99")
			}

			name := fmt.Sprintf("NF-Full-Isolated-%d-%s", os.Getpid(), stack)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			httpServer := &http.Server{
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, "nf-full-tunnel-fixture")
				}),
				ReadHeaderTimeout: 5*time.Second,
			}
			defer httpServer.Close()
			go httpServer.Serve(listener)
			dnsListener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer dnsListener.Close()
			var queries atomic.Int32
			ready := make(chan struct{})
			done := make(chan error, 1)
			dnsServer := &mDNS.Server{
				PacketConn: dnsListener,
				NotifyStartedFunc: func() { close(ready) },
				Handler: mDNS.HandlerFunc(func(w mDNS.ResponseWriter, req *mDNS.Msg) {
					reply := new(mDNS.Msg)
					reply.SetReply(req)
					if len(req.Question) == 1 && req.Question[0].Name == "probe.nf-isolated.invalid." && req.Question[0].Qtype == mDNS.TypeA {
						reply.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: req.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(192, 0, 2, 42)}}
						queries.Add(1)
					} else {
						reply.Rcode = mDNS.RcodeRefused
					}
					_ = w.WriteMsg(reply)
				}),
			}
			go func() { done <- dnsServer.ActivateAndServe() }()
			select {
			case <-ready:
			case err := <-done:
				t.Fatal(err)
			case <-time.After(5*time.Second):
				t.Fatal("DNS fixture not ready")
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if err := dnsServer.ShutdownContext(ctx); err != nil {
					t.Error(err)
				}
			}()
			// No route_address or exclusions: exercise the native default route
			// generation and the original DNSModeHijack WFP policy together.
			config := fmt.Sprintf(`{
			  "log":{"level":"debug"},
			  "inbounds":[{"type":"tun","tag":"tun","interface_name":%q,
			    "address":["172.29.254.1/30","fd42:29:254::1/126"],"mtu":1400,"stack":%q,
			    "auto_route":true,"strict_route":true,"dns_mode":"hijack"}],
			  "dns":{"servers":[{"type":"udp","tag":"fixture","server":"127.0.0.1","server_port":%d,"detour":"local"}],"final":"fixture","disable_cache":true},
			  "outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
			  "route":{"rules":[
			    {"inbound":["tun"],"port":[53],"action":"hijack-dns"},
			    {"inbound":["tun"],"ip_cidr":["198.51.100.77/32","2001:db8:1::77/128"],"action":"route","outbound":"local","override_address":"127.0.0.1"},
			    {"action":"reject"}
			  ],"final":"local"}
			}`, name, stack, dnsListener.LocalAddr().(*net.UDPAddr).Port)
			ctx := Context(t.Context())
			var opts option.Options
			if err := json.UnmarshalContext(ctx, []byte(config), &opts); err != nil {
				t.Fatal(err)
			}
			instance, err := box.New(box.Options{Context: ctx, Options: opts})
			if err != nil {
				t.Fatal(err)
			}
			var cleanup func() error
			defer func() {
				if err := instance.Close(); err != nil {
					t.Error(err)
				}
				if cleanup != nil {
					if err := cleanup(); err != nil {
						t.Error(err)
					}
				}
				if err := tun.NFTestStrictRouteFiltersAbsent(); err != nil {
					t.Error(err)
				}
				deadline := time.Now().Add(20*time.Second)
				for {
					_, ifaceErr := net.InterfaceByName(name)
					if nfTunRouteAliases(t, "0.0.0.0/0") == "" && nfTunRouteAliases(t, "::/0") == "" && ifaceErr != nil {
						break
					}
					if time.Now().After(deadline) {
						t.Error("full tunnel routes or adapter retained")
						break
					}
					time.Sleep(500*time.Millisecond)
				}
				for _, p := range probes {
					requireAnswer(p, p.peer, "192.0.2.99")
				}
				t.Log("PASS direct DNS restored after full tunnel close")
			}()
			if err := instance.Start(); err != nil {
				t.Fatal(err)
			}
			iface, err := net.InterfaceByName(name)
			if err != nil {
				t.Fatal(err)
			}
			blocks, verify, err := tun.NFTestReadDNSLeakPolicy(uint32(iface.Index))
			if err != nil {
				t.Fatal(err)
			}
			cleanup = verify
			for _, prefix := range []string{"0.0.0.0/0", "::/0"} {
				if aliases := nfTunRouteAliases(t, prefix); !strings.EqualFold(aliases, name) {
					t.Fatalf("default route %s not exclusively on Wintun: %q", prefix, aliases)
				}
			}
			t.Log("PASS production dual-stack default routes and six WFP filters")
			for _, p := range probes {
				before := queries.Load()
				out, err := runProbe(p, p.peer)
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || (exitErr.ExitCode() != 37 && (p.network != "udp" || exitErr.ExitCode() != 38)) {
					t.Fatalf("direct DNS %s %s must be blocked: %v %q", p.network, p.peer, err, out)
				}
				if err := tun.NFTestWaitDNSAppDrop(blocks[p.filter], p.path, p.protocol); err != nil {
					t.Fatal(err)
				}
				if queries.Load() != before {
					t.Fatal("direct DNS unexpectedly reached the TUN resolver")
				}
				requireAnswer(p, p.target, "192.0.2.42")
				if queries.Load() != before+1 {
					t.Fatal("tunneled DNS did not reach the configured resolver exactly once")
				}
				t.Logf("PASS production DNS block and permitted tunnel %s %s", p.network, p.peer)
			}
			for _, target := range []string{"198.51.100.77", "2001:db8:1::77"} {
				url := "http://" + net.JoinHostPort(target, fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)) + "/"
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				out, err := exec.CommandContext(ctx, curl, "--noproxy", "*", "--fail", "--silent", "--show-error", "--max-time", "8", url).CombinedOutput()
				cancel()
				if err != nil || string(out) != "nf-full-tunnel-fixture" {
					t.Fatalf("full tunnel HTTP %s: %v %q", target, err, out)
				}
				nfHalfClose(t, target)
				t.Logf("PASS full tunnel routed TCP %s", target)
			}
		})
	}
}
