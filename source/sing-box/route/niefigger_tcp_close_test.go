package route

import (
	"errors"
	"fmt"
	"net"
	"testing"
)

func TestNFPatch0015DisconnectedTCPHalfClose(t *testing.T) {
	for _, tt := range []struct {
		name string
		err error
		want bool
	}{
		{"nil", nil, false},
		{"half-close", &net.OpError{Op: "close", Net: "tcp", Err: errors.New("endpoint not connected")}, true},
		{"wrapped", fmt.Errorf("close: %w", &net.OpError{Op: "close", Net: "tcp", Err: errors.New("endpoint not connected")}), true},
		{"read", &net.OpError{Op: "read", Net: "tcp", Err: errors.New("endpoint not connected")}, false},
		{"write", &net.OpError{Op: "write", Net: "tcp", Err: errors.New("endpoint not connected")}, false},
		{"udp", &net.OpError{Op: "close", Net: "udp", Err: errors.New("endpoint not connected")}, false},
		{"reset", &net.OpError{Op: "close", Net: "tcp", Err: errors.New("connection reset by peer")}, false},
		{"untyped", errors.New("endpoint not connected"), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := isDisconnectedTCPHalfClose(tt.err); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}
