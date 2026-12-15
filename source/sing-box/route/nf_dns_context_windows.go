package route

import (
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/winpowrprof"
	"github.com/sagernet/sing/service"
)

// WindowsDNSContext belongs to one Box lifetime. The initial integration
// admits no owned TUN, so the sampler must never exclude any interface.
// Serialize power transitions, snapshot admission and terminal shutdown.
type WindowsDNSContext struct {
	mu sync.Mutex
	observer *nfWindowsDNSObserver
	suspended bool
	closed bool
}

func (c *WindowsDNSContext) Snapshot() (uint64, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.suspended || c.observer == nil {
		return 0, ""
	}
	return c.observer.snapshot()
}

func (c *WindowsDNSContext) attach(o *nfWindowsDNSObserver) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.observer != nil || o == nil {
		return false
	}
	c.observer = o
	return true
}

func (c *WindowsDNSContext) close() error {
	c.mu.Lock()
	c.closed = true
	o := c.observer
	c.observer = nil
	c.mu.Unlock()
	// Never join the sampling worker or native callbacks under the
	// context mutex. Snapshot remains permanently unavailable.
	if o != nil {
		return o.Close()
	}
	return nil
}

func (c *WindowsDNSContext) powerEvent(event int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	switch event {
	case winpowrprof.EVENT_SUSPEND:
		c.suspended = true
		if c.observer != nil {
			c.observer.invalidate()
		}
	case winpowrprof.EVENT_RESUME, winpowrprof.EVENT_RESUME_AUTOMATIC:
		// Invalidate even when the physical identity appears unchanged.
		// An in-flight pre-resume sample must not republish that generation.
		if c.observer != nil {
			c.observer.invalidate()
		}
		c.suspended = false
	}
}

func (r *NetworkManager) nfStartWindowsDNSContext(scope *adapter.Scope) {
	c := service.FromContext[*WindowsDNSContext](r.ctx)
	if c == nil {
		return
	}
	scope.Add(c.close)
	o, err := nfNewWindowsDNSObserver(r.networkMonitor, func() []string { return nil })
	if err != nil {
		r.logger.Warn("Windows DNS observer unavailable; scoped cache bypassed: ", err)
		return
	}
	if !c.attach(o) {
		_ = o.Close()
	}
}

func (r *NetworkManager) nfWindowsDNSPowerEvent(event int) {
	c := service.FromContext[*WindowsDNSContext](r.ctx)
	if c != nil {
		c.powerEvent(event)
	}
}
