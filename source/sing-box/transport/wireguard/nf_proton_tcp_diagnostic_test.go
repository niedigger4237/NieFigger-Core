package wireguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
)

func TestNFProtonTCPDiagnosticDialFailure(t *testing.T) {
	d := &protonTestDialer{dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return nil, fmt.Errorf("sensitive fixture: %w", syscall.ECONNREFUSED)
	}}
	b, err := newProtonTCPBind(t.Context(), d, netip.MustParseAddrPort("127.0.0.1:443"), nil)
	if err != nil { t.Fatal(err) }
	var lines []string
	b.diagnostic = func(args ...any) { lines = append(lines, fmt.Sprint(args...)) }
	defer b.Close()
	fns, _, err := b.Open(0)
	if err != nil { t.Fatal(err) }
	n, err := fns[0]([][]byte{make([]byte, 128)}, make([]int, 1), make([]conn.Endpoint, 1))
	if n != 0 || err != nil { t.Fatalf("receive %d %v", n, err) }
	log := strings.Join(lines, "\n")
	for _, want := range []string{"bind opened", "dial start", "127.0.0.1:443", "dial failed", "connection_refused"} {
		if !strings.Contains(log, want) { t.Fatalf("missing %s: %s", want, log) }
	}
	if strings.Contains(log, "sensitive fixture") { t.Fatal("raw error leaked") }
}

func TestNFProtonTCPDiagnosticFrameSampling(t *testing.T) {
	b := &protonTCPBind{}
	var lines []string
	b.diagnostic = func(args ...any) { lines = append(lines, fmt.Sprint(args...)) }
	packet := append([]byte{1,0,0,0}, []byte("secret fixture")...)
	b.logFrame("tx", 1, 1, packet)
	b.logFrame("rx", 1, 1, []byte{2,0,0,0})
	b.logFrame("rx", 1, 12, []byte{4,0,0,0})
	b.logFrame("tx", 9, 1, packet)
	if len(lines) != 2 || !strings.Contains(lines[0], "handshake_initiation") || !strings.Contains(lines[1], "handshake_response") { t.Fatal(lines) }
	if strings.Contains(strings.Join(lines, " "), "secret") { t.Fatal("packet payload leaked") }
	if protonTCPDiagnosticError(errors.New("secret")) != "other_io_error" { t.Fatal("raw error leaked") }
}
