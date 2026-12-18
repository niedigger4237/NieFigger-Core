package wireguard

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
)

type protonTCPByeDPITestConn struct {
	net.Conn
	writes [][]byte
	failAt int
}

func (c *protonTCPByeDPITestConn) Write(p []byte) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	if len(c.writes) == c.failAt { return 0, io.ErrClosedPipe }
	return len(p), nil
}

func TestNFProtonTCPByeDPISplit(t *testing.T) {
	raw := &protonTCPByeDPITestConn{}
	w := &protonTCPByeDPIConn{Conn: raw}
	first := []byte{0,148,1,0,0,0,7}
	second := []byte{0,4,1,2,3,4}
	for _, p := range [][]byte{first,second} {
		if n, err := w.Write(p); n != len(p) || err != nil { t.Fatal(n,err) }
	}
	if len(raw.writes) != 3 || !bytes.Equal(raw.writes[0], first[:1]) ||
		!bytes.Equal(raw.writes[1], first[1:]) || !bytes.Equal(raw.writes[2], second) {
		t.Fatal("unexpected split contract")
	}
	fresh := &protonTCPByeDPIConn{Conn: &protonTCPByeDPITestConn{failAt:2}}
	if n, err := fresh.Write(first); n != 1 || !errors.Is(err,io.ErrClosedPipe) {
		t.Fatal("partial write must invalidate stream",n,err)
	}
}
