package wireguard

import (
	"context"
	"errors"
	"net"
	"reflect"
	"syscall"
	"testing"
)

func TestNFPatch0021SocketControlOrderAndFailure(t *testing.T) {
	for _, name := range []string{"nil", "success", "protect-error", "bind-error"} {
		t.Run(name, func(t *testing.T) {
			wantErr := errors.New("socket control failed")
			var calls []string
			protect := func(string, string, syscall.RawConn) error {
				calls = append(calls, "protect")
				if name == "protect-error" { return wantErr }
				return nil
			}
			bind := func(fd int) error {
				if fd < 0 { t.Fatal("invalid socket descriptor") }
				calls = append(calls, "bind")
				if name == "bind-error" { return wantErr }
				return nil
			}
			if name == "nil" { bind = nil }
			config := net.ListenConfig{Control: nfAndroidWireGuardSocketControl(protect, bind)}
			pc, err := config.ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
			if pc != nil { defer pc.Close() }
			want := []string{"protect"}
			if name == "success" || name == "bind-error" { want = append(want, "bind") }
			if !reflect.DeepEqual(calls, want) { t.Fatalf("control order: %v want %v", calls, want) }
			if name == "protect-error" || name == "bind-error" {
				if !errors.Is(err, wantErr) || pc != nil { t.Fatalf("socket error lost: %v", err) }
			} else if err != nil || pc == nil { t.Fatalf("socket failed: %v", err) }
		})
	}
}

func TestNFPatch0021ClosedVPNRestart(t *testing.T) {
	for _, port := range []uint16{0, 51820} {
		e := &Endpoint{options: EndpointOptions{ListenPort: port}}
		if err := e.RestartAndroidAfterInterfaceChange(); !errors.Is(err, net.ErrClosed) { t.Fatal(err) }
	}
}
