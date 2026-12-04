package manageddns

import (
	"reflect"
	"sync"
)

// Serializes observer updates/failure with an intentional stop. A stopped
// session cannot publish endpoints or signal a failure into its successor.
type snapshotPump struct {
	mu      sync.Mutex
	stopped bool
	done    chan struct{}
}

func startSnapshotPump[T any](initial T, read func() (T, error), publish func(T), fail func(error)) *snapshotPump {
	p := &snapshotPump{done: make(chan struct{})}
	go func() {
		defer close(p.done)
		previous := initial
		for {
			next, err := read()
			p.mu.Lock()
			if p.stopped {
				p.mu.Unlock()
				return
			}
			if err != nil {
				fail(err)
				p.mu.Unlock()
				return
			}
			if !reflect.DeepEqual(previous, next) {
				previous = next
				publish(next)
			}
			p.mu.Unlock()
		}
	}()
	return p
}

// closeRead must unblock the reader. The caller serializes stop calls.
// Wait for the old reader before clearing state or starting another observer.
func (p *snapshotPump) stop(closeRead, clear func()) {
	p.mu.Lock()
	p.stopped = true
	p.mu.Unlock()
	closeRead()
	<-p.done
	clear()
}

// Managed System DNS needs an initial authoritative snapshot before core
// startup. Optional ROOT persistence must not consume the supervisor's
// readiness window while waiting on Android Binder or the first network.
// Its empty initial generation admits no cache until the pump publishes.
func startDNSObserverPump(managed bool, read func() (dnsSnapshot, error), publish func(dnsSnapshot), fail func(error)) (*snapshotPump, error) {
	var initial dnsSnapshot
	if managed {
		var err error
		initial, err = read()
		if err != nil {
			return nil, err
		}
		publish(initial)
	}
	return startSnapshotPump(initial, read, publish, fail), nil
}
