package chainstats

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Exercise the same counter-aware copy and half-close helpers used by sing-box.
func TestNFPatch0025TCPBoundaryCopyAndHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer listener.Close()
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second))
	raw, err := net.DialTimeout("tcp4", listener.Addr().String(), 3*time.Second)
	if err != nil { t.Fatal(err) }
	defer raw.Close()
	peer, err := listener.Accept()
	if err != nil { t.Fatal(err) }
	defer peer.Close()
	raw.SetDeadline(time.Now().Add(3*time.Second))
	peer.SetDeadline(time.Now().Add(3*time.Second))
	registry := NewRegistry()
	wrapped := registry.Register("tcp").Conn(raw)
	type result struct { data []byte; err error }
	done := make(chan result, 1)
	go func() {
		data, err := io.ReadAll(peer)
		if err == nil { _, err = peer.Write([]byte("reply")) }
		if err == nil { err = peer.(*net.TCPConn).CloseWrite() }
		done <- result{data,err}
	}()
	if _, err := bufio.Copy(wrapped, bytes.NewReader([]byte("request"))); err != nil { t.Fatal(err) }
	if err := N.CloseWrite(wrapped); err != nil { t.Fatal(err) }
	var reply bytes.Buffer
	if _, err := bufio.Copy(&reply, wrapped); err != nil { t.Fatal(err) }
	r := <-done
	if r.err != nil || string(r.data)!="request" || reply.String()!="reply" { t.Fatalf("half-close: %q %q %v",r.data,reply.String(),r.err) }
	if got:=registry.Snapshot()["tcp"]; got!=(Bytes{RX:5,TX:7}) { t.Fatal(got) }
}
