package route

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/logger"
)

type s38Socket struct {
	net.Conn
	closed atomic.Int32
	fin    atomic.Int32
}

func (s *s38Socket) Close() error {
	s.closed.Add(1)
	return s.Conn.Close()
}

func (s *s38Socket) CloseWrite() error {
	s.fin.Add(1)
	if tcp, ok := s.Conn.(*net.TCPConn); ok {
		return tcp.CloseWrite()
	}
	return nil
}

func TestNFS38HalfClose(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		t.Run(map[bool]string{true: "download", false: "upload"}[reverse], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				app, a := net.Pipe()
				b, server := net.Pipe()
				defer app.Close()
				defer server.Close()
				in, out := &s38Socket{Conn: a}, &s38Socket{Conn: b}
				relay := newTCPRelay(in, out, halfClosedIdle)
				m := ConnectionManager{logger: logger.NOP()}
				var done atomic.Bool
				var calls atomic.Int32
				callback := func(error) { calls.Add(1) }
				var src, dst net.Conn = in, relay
				reader, writer := app, server
				socket := out
				if reverse {
					src, dst = dst, src
					reader, writer = writer, reader
					socket = in
				}
				go m.connectionCopy(t.Context(), dst, src, !reverse, &done, callback)
				synctest.Wait()
				time.Sleep(2 * halfClosedIdle)
				if calls.Load() != 0 || out.closed.Load() != 0 {
					t.Fatal("closed before FIN")
				}
				// Also exercises EOF found during the initial payload read.
				m.finishConnectionCopy(t.Context(), src, dst, nil, reverse, &done, callback)
				if socket.fin.Load() != 1 {
					t.Fatal("missing FIN")
				}
				for i := 0; i < 6; i++ {
					time.Sleep(halfClosedIdle * 3 / 4)
					go func() { _, _ = writer.Write([]byte("a")) }()
					var buf [1]byte
					if _, err := io.ReadFull(reader, buf[:]); err != nil || buf[0] != 'a' {
						t.Fatalf("active flow interrupted: %v", err)
					}
					synctest.Wait()
				}
				time.Sleep(halfClosedIdle - time.Second)
				if calls.Load() != 0 {
					t.Fatal("early shutdown")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if calls.Load() != 1 || in.closed.Load() != 1 || out.closed.Load() != 1 || relay.timer != nil {
					t.Fatal("idle cleanup incomplete")
				}
			})
		})
	}
}

func TestNFS38BlockedWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		app, in := net.Pipe()
		out, server := net.Pipe()
		defer app.Close()
		defer server.Close()
		r := newTCPRelay(in, out, halfClosedIdle)
		m := ConnectionManager{logger: logger.NOP()}
		var done atomic.Bool
		done.Store(true)
		var finished atomic.Bool
		go m.connectionCopy(t.Context(), r, in, true, &done, func(error) { finished.Store(true) })
		r.halfClosed()
		if _, err := server.Write([]byte("blocked")); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		time.Sleep(halfClosedIdle + time.Second)
		synctest.Wait()
		if !finished.Load() {
			t.Fatal("writer still blocked")
		}
	})
}

func s38Pair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	a, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err := l.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	return a, b
}

func TestNFS38Loopback(t *testing.T) {
	app, a := s38Pair(t)
	b, server := s38Pair(t)
	m := ConnectionManager{logger: logger.NOP()}
	r := newTCPRelay(a, b, halfClosedIdle)
	var done atomic.Bool
	var calls atomic.Int32
	callback := func(error) { calls.Add(1) }
	var wg sync.WaitGroup
	wg.Go(func() { m.connectionCopy(t.Context(), a, r, false, &done, callback) })
	wg.Go(func() { m.connectionCopy(t.Context(), r, a, true, &done, callback) })
	deadline := time.Now().Add(5 * time.Second)
	for _, s := range []*net.TCPConn{app, a, b, server} {
		if err := s.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
	if err := app.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(server); err != nil || len(data) != 0 {
		t.Fatalf("FIN: %q %v", data, err)
	}
	if _, err := server.Write([]byte("last reply")); err != nil {
		t.Fatal(err)
	}
	if err := server.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(app); err != nil || string(data) != "last reply" {
		t.Fatalf("truncated reply: %q %v", data, err)
	}
	wg.Wait()
	if calls.Load() != 1 || r.timer != nil {
		t.Fatal("not finalized")
	}
}

func TestNFS38ConcurrentShutdown(t *testing.T) {
	for range 64 {
		synctest.Test(t, func(t *testing.T) {
			a, b := net.Pipe()
			in, out := &s38Socket{Conn: a}, &s38Socket{Conn: b}
			m := ConnectionManager{logger: logger.NOP()}
			tracked := m.TrackConn(out)
			r := newTCPRelay(in, tracked, time.Nanosecond)
			var wg sync.WaitGroup
			wg.Go(r.halfClosed)
			wg.Go(func() { r.progress(1) })
			wg.Go(m.CloseAll)
			wg.Go(func() { tracked.Close() })
			wg.Go(r.shutdown)
			wg.Go(r.shutdown)
			wg.Wait()
			synctest.Wait()
			if m.Count() != 0 || out.closed.Load() != 1 || in.closed.Load() != 1 {
				t.Fatal("duplicate close or retained socket")
			}
		})
	}
}
