package hdvpn

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	M "github.com/sagernet/sing/common/metadata"
)

type binder func(fd int, generation int64) (int64, error)

func (f binder) BindHandshakeDetourSocket(fd int, expected int64) (int64, error) {
	return f(fd, expected)
}

func TestHD3SocketGeneration(t *testing.T) {
	addr := netip.MustParseAddrPort("127.0.0.1:17992")
	var epoch atomic.Int64
	var attempts atomic.Int32
	epoch.Store(10)
	p := binder(func(fd int, expected int64) (int64, error) {
		attempts.Add(1)
		if fd < 0 {
			return 0, errors.New("fd")
		}
		if epoch.Load() == -1 {
			return 0, errors.New("private platform data")
		}
		return epoch.Load(), nil
	})
	ctx := With(t.Context(), p, "helper", addr, addr, false)
	if Get(ctx, "other") != nil {
		t.Fatal("wrong helper")
	}
	s := Get(ctx, "helper")
	dst := M.SocksaddrFromNetIP(addr)
	bad := M.ParseSocksaddr("127.0.0.1:17991")
	if _, err := s.ListenPacket(ctx, bad); err == nil {
		t.Fatal("wrong endpoint")
	}
	if _, err := s.DialContext(ctx, "tcp", dst); err == nil || attempts.Load() != 0 {
		t.Fatal("wrong transport")
	}
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			c, err := s.ListenPacket(ctx, dst)
			if err != nil {
				t.Error(err)
				return
			}
			c.Close()
		})
	}
	group.Wait()
	if attempts.Load() != 12 {
		t.Fatal("missing socket protection")
	}
	for _, v := range []int64{11, 0, -1} {
		epoch.Store(v)
		if _, err := s.DialContext(ctx, "udp", dst); err == nil || err.Error() == "private platform data" {
			t.Fatal("unprotected connection")
		}
		if _, err := s.ListenPacket(ctx, dst); err == nil {
			t.Fatal("unprotected listener")
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.DialContext(cancelled, "udp", dst); err == nil {
		t.Fatal("cancelled connect")
	}
}
