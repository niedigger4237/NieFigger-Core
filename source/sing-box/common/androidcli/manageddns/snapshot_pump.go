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
