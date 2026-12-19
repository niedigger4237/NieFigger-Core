package wireguard

import (
	"bytes"
	"context"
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

func TestNFProtonTCPMultiSplitPreservesBytes(t *testing.T) {
	raw := &protonTCPByeDPITestConn{}
	w := &protonTCPByeDPIConn{Conn: raw, strategy: "split_multi"}
	p := []byte{0, 4, 1, 2, 3, 4}
	if n, err := w.Write(p); n != len(p) || err != nil { t.Fatal(n, err) }
	if len(raw.writes) != 3 || !bytes.Equal(bytes.Join(raw.writes, nil), p) { t.Fatal("record changed") }
}

func TestNFProtonTCPAdaptiveCacheRequiresMatchingAuthenticatedResponse(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &protonTCPStream{strategy: "split_multi", pending:true, pendingIndex:42}
	s := &protonTCPSession{ctx: ctx, adaptive:true, stream:stream}
	b := &protonTCPBind{}
	e := &protonTCPAuthenticatedEndpoint{bind:b, session:s, stream:stream}
	e.NFConfirmTCPHandshake(41)
	if s.cached != "" { t.Fatal("wrong index cached") }
	e.NFConfirmTCPHandshake(42)
	if s.cached != "split_multi" || stream.pending { t.Fatal("authenticated candidate not cached") }
	s.stream = &protonTCPStream{}
	stream.pending = true
	e.NFConfirmTCPHandshake(42)
	if !stream.pending { t.Fatal("stale stream confirmed") }
}

func TestNFProtonTCPStrategyValidation(t *testing.T) {
	for _, v := range []string{"", "baseline", "split", "split_multi", "adaptive"} {
		if !validProtonTCPByeDPIStrategy(v) { t.Fatal(v) }
	}
	for _, v := range []string{"fake", "disorder", "oob", "hybrid"} {
		if validProtonTCPByeDPIStrategy(v) { t.Fatal(v) }
	}
}

func (c *protonTCPByeDPITestConn) Close() error { return nil }

func TestNFProtonTCPAdaptiveFailedTrialAdvances(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream := &protonTCPStream{Conn:&protonTCPByeDPITestConn{}, strategy:"baseline", pending:true}
	s := &protonTCPSession{ctx:ctx, adaptive:true, stream:stream, cached:"baseline"}
	s.invalidate(stream)
	if s.stream != nil || s.cached != "" || s.candidate != 1 { t.Fatal("failed trial not advanced") }
	s.invalidate(stream)
	if s.candidate != 1 { t.Fatal("stale failure advanced active candidate") }
}
