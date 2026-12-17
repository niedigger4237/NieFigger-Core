//go:build with_utls

package include

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
)

// Synthetic Reality peers terminate on a local listener that never completes
// a handshake. Exercise the real TCP and gRPC constructors and cancellation.
func TestAutoSelectHappReality(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	key := base64.RawURLEncoding.EncodeToString(append([]byte{9}, make([]byte, 31)...))
	var members, proxies []string
	for i := 1; i <= 14; i++ {
		members = append(members, fmt.Sprintf(`{"tag":"proxy-%d","outbound":"nf-%d"}`, i, i))
		transport := ""
		if i%2 == 0 {
			transport = `,"transport":{"type":"grpc","service_name":"check"}`
		}
		proxies = append(proxies, fmt.Sprintf(`{"type":"vless","tag":"nf-%d","server":"127.0.0.1","server_port":%d,"uuid":"00000000-0000-4000-8000-%012d","tls":{"enabled":true,"server_name":"origin.invalid","utls":{"enabled":true,"fingerprint":"chrome"},"reality":{"enabled":true,"public_key":"%s","short_id":"01"}}%s}`, i, port, i, key, transport))
	}
	config := `{"log":{"disabled":true},"outbounds":[{"type":"auto_select","tag":"auto","strategy":"leastLoad",
	"least_load":{"expected":1,"max_rtt":"3s","baselines":["3s"],"tolerance":1},
	"observer":{"type":"burstObservatory","destination":"https://check.invalid/generate_204","interval":"8h","timeout":"3s","sampling":1,"connectivity":""},
	"members":[` + strings.Join(members, ",") + `]},` + strings.Join(proxies, ",") + `,{"type":"direct","tag":"direct"}]}`
	b, err := testAutoBox(t, Context(t.Context()), config)
	if err != nil {
		t.Fatal(err)
	}
	g := b.Outbound().Default().(*group.AutoSelect)
	if len(g.All()) != 14 {
		t.Fatal(g.All())
	}
	for _, tag := range g.All() {
		out, ok := b.Outbound().Outbound(tag)
		if !ok || out.Type() != C.TypeVLESS {
			t.Fatalf("unexpected member %q", tag)
		}
	}
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal("no initial probe", err)
	}
	defer conn.Close()
	for _, n := range []string{"tcp", "udp"} {
		if _, err := g.SelectForConnection(t.Context(), n); !errors.Is(err, group.ErrNoEligibleMember) {
			t.Fatalf("unverified %s route: %v", n, err)
		}
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}
