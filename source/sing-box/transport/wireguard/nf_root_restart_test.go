package wireguard

import (
	"errors"
	"net"
	"sync"
	"testing"
)

func TestNFPatch0020ClosedDeviceRestart(t *testing.T) {
	e := &Endpoint{}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.RestartAfterInterfaceChange(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("closed endpoint restart: %v", err)
			}
			if err := e.BindUpdate(); err != nil { t.Errorf("closed endpoint bind: %v", err) }
			e.updateNetworkPause()
		}()
	}
	wg.Wait()
}
