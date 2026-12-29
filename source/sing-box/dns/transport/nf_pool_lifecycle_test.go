package transport

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
)

func TestNFS51PoolLifecycle(t *testing.T) {
	for _, mode := range []ConnPoolMode{ConnPoolSingle, ConnPoolOrdered} {
		t.Run(map[ConnPoolMode]string{ConnPoolSingle: "shared", ConnPoolOrdered: "ordered"}[mode], func(t *testing.T) {
			var dials, closes atomic.Int32
			p := NewConnPool(ConnPoolOptions[int]{Mode: mode, MaxInflight: 1, IsAlive: func(int) bool { return true }, Close: func(int, error) { closes.Add(1) }})
			defer p.Close()
			dial := func(context.Context) (int, error) { return int(dials.Add(1)), nil }
			first, _, err := p.Acquire(t.Context(), dial)
			if err != nil {
				t.Fatal(err)
			}
			p.Release(first, true)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if got, _, err := p.Acquire(ctx, dial); !errors.Is(err, context.Canceled) || got != 0 {
				t.Errorf("canceled acquire returned %d, %v", got, err)
			}
			next, created, err := p.Acquire(t.Context(), dial)
			if err != nil || created || next != first {
				t.Errorf("lost warm connection %d %v %v", next, created, err)
			}
			p.Reset()
			p.Release(next, true)
			p.Invalidate(next, net.ErrClosed)
			if closes.Load() != 1 {
				t.Errorf("reset and late release closed %d times", closes.Load())
			}
			got, _, err := p.Acquire(t.Context(), dial)
			if err != nil || got == first {
				t.Fatal("failed to reconnect", err)
			}
			var group sync.WaitGroup
			group.Go(func() { _ = p.Close() })
			group.Go(func() { p.Release(got, false) })
			group.Go(func() { p.Invalidate(got, net.ErrClosed) })
			group.Wait()
			if closes.Load() != 2 {
				t.Errorf("closed %d times for 2 generations", closes.Load())
			}
		})
	}
}

func TestNFS51PoolLateDial(t *testing.T) {
	for _, mode := range []ConnPoolMode{ConnPoolSingle, ConnPoolOrdered} {
		closed := make(chan int, 2)
		p := NewConnPool(ConnPoolOptions[int]{Mode: mode, IsAlive: func(int) bool { return true }, Close: func(v int, _ error) { closed <- v }})
		entered, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, _, err := p.Acquire(t.Context(), func(ctx context.Context) (int, error) { close(entered); <-release; return 1, nil })
			done <- err
		}()
		<-entered
		_ = p.Close()
		close(release)
		if err := <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
		if got := <-closed; got != 1 {
			t.Fatal("stale connection published")
		}
	}
}
