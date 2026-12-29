//go:build !linux

package dialer

import "net"

func newMasqueBatchRead(_ *net.UDPConn) func([]byte) (int,error) { return nil }
