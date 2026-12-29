//go:build with_gvisor

package wireguard

import (
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/stack"
)

type nfBlockedDispatcher struct {
	stack.NetworkDispatcher
	entered, release chan struct{}
}

func (d nfBlockedDispatcher) DeliverNetworkPacket(tcpip.NetworkProtocolNumber, *stack.PacketBuffer) {
	close(d.entered)
	<-d.release
}

func TestNFS48Detach(t *testing.T) {
	d := nfBlockedDispatcher{entered: make(chan struct{}), release: make(chan struct{})}
	w := &stackDevice{}
	ep := (*wireEndpoint)(w)
	ep.Attach(d)
	var wg sync.WaitGroup
	packet := [][]byte{make([]byte, 20)}
	wg.Go(func() {
		if n, err := w.Write(packet, 0); n != 1 || err != nil {
			t.Error(n, err)
		}
	})
	<-d.entered
	wg.Go(func() { ep.Attach(nil) })
	close(d.release)
	wg.Wait()
	if n, err := w.Write(packet, 0); n != 0 || !errors.Is(err, os.ErrClosed) || ep.IsAttached() {
		t.Error(n, err)
	}
}
