//go:build with_gvisor

package tun

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/waiter"
)

type silentEndpoint struct {
	tcpip.Endpoint
	closes atomic.Int32
}

func (e *silentEndpoint) Close() { e.closes.Add(1) }
func (*silentEndpoint) Read(io.Writer, tcpip.ReadOptions) (tcpip.ReadResult, tcpip.Error) {
	return tcpip.ReadResult{}, &tcpip.ErrWouldBlock{}
}
func (*silentEndpoint) Write(tcpip.Payloader, tcpip.WriteOptions) (int64, tcpip.Error) {
	return 0, &tcpip.ErrWouldBlock{}
}
func (*silentEndpoint) Readiness(waiter.EventMask) waiter.EventMask { return 0 }

func TestNFS38GVisorShutdown(t *testing.T) {
	for _, buffered := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ep := new(silentEndpoint)
			c := newGTCPConn(new(waiter.Queue), ep, nil, nil)
			if err := c.SetDeadline(time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 2)
			go func() {
				if buffered {
					_, err := c.WaitReadBuffer()
					result <- err
				} else {
					_, err := c.Read(make([]byte, 1))
					result <- err
				}
			}()
			go func() { _, err := c.Write([]byte("x")); result <- err }()
			synctest.Wait()
			if len(result) != 0 {
				t.Fatal("fixture did not block")
			}
			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() { c.Close() })
				wg.Go(func() { c.SetDeadline(time.Time{}) })
			}
			wg.Wait()
			for range 2 {
				if err := <-result; !errors.Is(err, net.ErrClosed) {
					t.Fatalf("unexpected result %v", err)
				}
			}
			if ep.closes.Load() != 1 || c.readTimer != nil || c.writeTimer != nil || !c.wq.IsEmpty() {
				t.Fatal("retained timers, waiters or repeated endpoint close")
			}
			if !errors.Is(c.SetReadDeadline(time.Time{}), net.ErrClosed) || !errors.Is(c.SetWriteDeadline(time.Time{}), net.ErrClosed) {
				t.Fatal("rearmed after close")
			}
		})
	}
}
