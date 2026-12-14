//go:build windows && with_gvisor && nf_windows_tun_integration

package include

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
)

const nfTunTarget = "198.51.100.77"

// Only run on an explicitly opted-in disposable elevated Windows host.
// The single TEST-NET host route avoids redirecting runner control traffic.
func TestNFWindowsTunLifecycle(t *testing.T) {
	if os.Getenv("NF_WINDOWS_TUN_TEST") != "1" {
		t.Skip("requires explicit opt-in and an elevated disposable Windows host")
	}
	for _, stack := range []string{"system", "gvisor", "mixed"} {
		t.Run(stack, func(t *testing.T) {
			nfTestWindowsTunStack(t, stack)
		})
	}
}

func nfTunRouteAliases(t *testing.T) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference = 'Stop'; Get-NetRoute -AddressFamily IPv4 | Where-Object DestinationPrefix -eq '198.51.100.77/32' | Select-Object -ExpandProperty InterfaceAlias")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("query test route: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func nfTestWindowsTunStack(t *testing.T, stack string) {
	t.Helper()
	if existing := nfTunRouteAliases(t); existing != "" {
		t.Fatalf("test route already exists: %s", existing)
	}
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
	}), ReadHeaderTimeout: 5*time.Second}
	defer httpServer.Close()
	go httpServer.Serve(listener)

	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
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

	config := fmt.Sprintf(`{
	  "log": {"level":"debug"},
	  "inbounds": [{"type":"tun","tag":"tun","interface_name":%q,
	    "address":["172.29.254.1/30"],"mtu":1400,"stack":%q,
	    "auto_route":true,"strict_route":false,"dns_mode":"disabled",
	    "route_address":["198.51.100.77/32"]}],
	  "outbounds":[{"type":"direct","tag":"local","inet4_bind_address":"127.0.0.1"}],
	  "route":{"auto_detect_interface":true,"rules":[
	    {"inbound":["tun"],"ip_cidr":["198.51.100.77/32"],"action":"route","outbound":"local","override_address":"127.0.0.1"}
	  ],"final":"local"}
	}`, name, stack)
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
		deadline := time.Now().Add(20*time.Second)
		for {
			aliases := nfTunRouteAliases(t)
			_, ifaceErr := net.InterfaceByName(name)
			if aliases == "" && ifaceErr != nil {
				t.Log("PASS adapter and test route removed")
				break
			}
			if time.Now().After(deadline) {
				t.Errorf("cleanup incomplete: route aliases=%q interface error=%v", aliases, ifaceErr)
				break
			}
			time.Sleep(500*time.Millisecond)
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
	// Query the IPv4 IP interface, and keep the 1400 assertion.
	t.Logf("adapter MTU=%d; checking IPv4 network-layer MTU", iface.MTU)
	queryCtx, cancelQuery := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelQuery()
	query := fmt.Sprintf("$ErrorActionPreference = 'Stop'; (Get-NetIPInterface -InterfaceIndex %d -AddressFamily IPv4).NlMtu", iface.Index)
	out, err := exec.CommandContext(queryCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", query).CombinedOutput()
	if err != nil {
		t.Fatalf("query IPv4 MTU: %v: %s", err, out)
	}
	if mtu := strings.TrimSpace(string(out)); mtu != "1400" {
		t.Fatalf("unexpected IPv4 network-layer MTU %q; adapter MTU=%d", mtu, iface.MTU)
	}
	addrs, err := iface.Addrs()
	if err != nil {
		t.Fatal(err)
	}
	foundAddress := false
	for _, addr := range addrs {
		if addr.String() == "172.29.254.1/30" {
			foundAddress = true
		}
	}
	if !foundAddress {
		t.Fatalf("configured TUN IPv4 address missing: %v", addrs)
	}
	t.Log("PASS IPv4 network-layer MTU 1400 and configured address")
	if aliases := nfTunRouteAliases(t); !strings.EqualFold(aliases, name) {
		t.Fatalf("test route not exclusively on Wintun: %q", aliases)
	}
	t.Logf("PASS Wintun adapter %s and narrow route", name)

	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 12*time.Second}
	for i := 0; i < 3; i++ {
		token := fmt.Sprintf("/nf-tun-%s-%d", stack, i)
		url := fmt.Sprintf("http://%s:%d%s", nfTunTarget, listener.Addr().(*net.TCPAddr).Port, token)
		response, err := client.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil || response.StatusCode != 200 || string(body) != token {
			t.Fatalf("unexpected TCP payload: %d %q %v", response.StatusCode, body, readErr)
		}
	}
	t.Log("PASS direct OS TCP via Wintun")

	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:%d", nfTunTarget, udp.LocalAddr().(*net.UDPAddr).Port), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < 3; i++ {
		payload := []byte(fmt.Sprintf("nf-tun-udp-%s-%d", stack, i))
		if err := conn.SetDeadline(time.Now().Add(12*time.Second)); err != nil {
			t.Fatal(err)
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
}
