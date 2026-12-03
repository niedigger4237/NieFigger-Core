package chainstats

import (
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestNFPatch0023RegistryIsolationAndBound(t *testing.T) {
	r, other := NewRegistry(), NewRegistry()
	c := r.Register("exit")
	if c != r.Register("exit") || other.Register("exit") == c {
		t.Fatal("counter identity is not scoped to its registry")
	}
	if r.Register("") != nil {
		t.Fatal("empty key")
	}
	for i := 1; i < maxCounters; i++ {
		if r.Register(fmt.Sprint(i)) == nil {
			t.Fatal("premature limit")
		}
	}
	if r.Register("overflow") != nil || len(r.Snapshot()) != maxCounters {
		t.Fatal("unbounded registry")
	}
}

func TestNFPatch0023TCPBoundaryAndNonDestructiveSnapshot(t *testing.T) {
	r := NewRegistry()
	c := r.Register("edge")
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	a.SetDeadline(time.Now().Add(time.Second * 3))
	b.SetDeadline(time.Now().Add(time.Second * 3))
	wrapped := c.Conn(a)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 3)
		_, err := io.ReadFull(b, buf)
		if err == nil {
			_, err = b.Write([]byte("hello"))
		}
		done <- err
	}()
	if _, err := wrapped.Write([]byte("abc")); err != nil { t.Fatal(err) }
	if _, err := io.ReadFull(wrapped, make([]byte, 5)); err != nil { t.Fatal(err) }
	if err := <-done; err != nil { t.Fatal(err) }
	want := Bytes{RX: 5, TX: 3}
	if r.Snapshot()["edge"] != want || r.Snapshot()["edge"] != want {
		t.Fatal(r.Snapshot())
	}
	var disabled *Counter
	if disabled.Conn(a) != a { t.Fatal("disabled wrapper changed connection") }
}

func TestNFPatch0023PacketBoundary(t *testing.T) {
	r := NewRegistry()
	c := r.Register("udp")
	a, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer a.Close()
	b, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil { t.Fatal(err) }
	defer b.Close()
	a.SetDeadline(time.Now().Add(3*time.Second))
	b.SetDeadline(time.Now().Add(3*time.Second))
	wrapped := c.Packet(a)
	if _, err = wrapped.WriteTo([]byte("abc"), b.LocalAddr()); err != nil { t.Fatal(err) }
	if _, _, err = b.ReadFrom(make([]byte, 16)); err != nil { t.Fatal(err) }
	if _, err = b.WriteTo([]byte("hello"), a.LocalAddr()); err != nil { t.Fatal(err) }
	if _, _, err = wrapped.ReadFrom(make([]byte, 16)); err != nil { t.Fatal(err) }
	if got := r.Snapshot()["udp"]; got != (Bytes{RX: 5, TX: 3}) { t.Fatal(got) }
	var disabled *Counter
	if disabled.Packet(a) != a { t.Fatal("disabled wrapper changed packet connection") }
}

func TestNFPatch0023ConcurrentSnapshots(t *testing.T) {
	r := NewRegistry()
	c := r.Register("edge")
	var wg sync.WaitGroup
	for i:=0; i<8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j:=0; j<1000; j++ {
				c.rx.Add(1)
				c.tx.Add(2)
				_ = r.Snapshot()
			}
		}()
	}
	wg.Wait()
	if got := r.Snapshot()["edge"]; got != (Bytes{RX:8000, TX:16000}) { t.Fatal(got) }
}
