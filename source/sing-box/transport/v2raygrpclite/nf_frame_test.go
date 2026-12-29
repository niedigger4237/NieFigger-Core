package v2raygrpclite

import (
	"bytes"
	"errors"
	"io"
	"strconv"
	"testing"

	"github.com/sagernet/sing/common/buf"
)

type nfShortWriter struct{ err error }

func (w nfShortWriter) Write(p []byte) (int, error) { return len(p) - 1, w.err }

func TestNFS52GunFrame(t *testing.T) {
	for _, failure := range []error{nil, io.ErrClosedPipe} {
		c := newGunConn(nil, nfShortWriter{failure}, nil)
		want := failure
		if want == nil {
			want = io.ErrShortWrite
		}
		if n, err := c.Write([]byte("abc")); n != 2 || !errors.Is(err, want) {
			t.Errorf("partial frame payload=%d err=%v", n, err)
		}
		b := buf.NewSize(c.FrontHeadroom() + 3)
		b.Resize(c.FrontHeadroom(), 0)
		_, _ = b.Write([]byte("abc"))
		if err := c.WriteBuffer(b); !errors.Is(err, want) {
			t.Errorf("WriteBuffer err=%v", err)
		}
	}
	var wire bytes.Buffer
	c := newGunConn(&wire, &wire, nil)
	for _, n := range []int{1, 127, 128, 16384} {
		payload := bytes.Repeat([]byte{42}, n)
		if written, err := c.Write(payload); err != nil || written != n {
			t.Fatal(written, err)
		}
		got := make([]byte, n)
		if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatal("frame mismatch", err)
		}
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func BenchmarkNFS52GunWrite(b *testing.B) {
	c := newGunConn(nil, io.Discard, nil)
	p := make([]byte, 1200)
	b.SetBytes(int64(len(p)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.Write(p); err != nil {
			b.Fatal(err)
		}
	}
}

// Each worker owns its GunConn. They share only the library's allocator.
func BenchmarkNFS571ParallelWrite(b *testing.B) {
	for _, size := range []int{4096, 16384} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			payload := bytes.Repeat([]byte{0x2a}, size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				c := newGunConn(nil, io.Discard, nil)
				for pb.Next() {
					if n, err := c.Write(payload); n != size || err != nil {
						b.Errorf("short write: %d %v", n, err)
						return
					}
				}
			})
		})
	}
}
