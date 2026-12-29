package xhttp

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestNFS52Reassembly(t *testing.T) {
	q := NewUploadQueue(3)
	for _, p := range []Packet{{Seq: 2, Payload: []byte("c")}, {Seq: 1, Payload: []byte("b")}, {Payload: []byte("aa")}} {
		if err := q.Push(p); err != nil {
			t.Fatal(err)
		}
	}
	var chunk [1]byte
	for _, v := range []byte("aab") {
		n, err := q.Read(chunk[:])
		if n != 1 || err != nil || chunk[0] != v {
			t.Fatal(n, err, chunk)
		}
	}
	for _, slot := range q.heap[:cap(q.heap)][len(q.heap):] {
		if slot.Payload != nil {
			t.Error("popped payload retained")
		}
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if len(q.heap) != 0 {
		t.Error("pending payload retained after close")
	}
	if _, err := q.Read(chunk[:]); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

type nfBody struct{ closed atomic.Int32 }

func (*nfBody) Read([]byte) (int, error) { return 0, io.EOF }
func (b *nfBody) Close() error           { b.closed.Add(1); return nil }

func TestNFS52QueueStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewUploadQueue(1)
		if err := q.Push(Packet{Seq: 1, Payload: []byte("a")}); err != nil {
			t.Fatal(err)
		}
		body := new(nfBody)
		done := make(chan error, 1)
		go func() { done <- q.Push(Packet{Reader: body}) }()
		synctest.Wait()
		_ = q.Close()
		if err := <-done; err == nil {
			t.Fatal("blocked push succeeded")
		}
		if body.closed.Load() != 0 {
			t.Fatal("unaccepted reader owned by queue")
		}
	})
	for range 100 {
		q := NewUploadQueue(1)
		body := new(nfBody)
		var wg sync.WaitGroup
		wg.Go(func() {
			if q.Push(Packet{Reader: body}) != nil {
				_ = body.Close()
			}
		})
		wg.Go(func() { _, _ = q.Read(make([]byte, 1)) })
		wg.Go(func() { _ = q.Close() })
		wg.Wait()
		if body.closed.Load() != 1 {
			t.Fatal("reader close count", body.closed.Load())
		}
	}
}
