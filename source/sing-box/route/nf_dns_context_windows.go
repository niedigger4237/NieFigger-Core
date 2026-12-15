package route

import (
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/winpowrprof"
	"github.com/sagernet/sing/service"
)

// WindowsDNSContext belongs to one Box lifetime. The initial integration
// admits no owned TUN, so the sampler must never exclude any interface.
type WindowsDNSContext struct {
	observer atomic.Pointer[nfWindowsDNSObserver]
	suspended atomic.Bool
}

func (c *WindowsDNSContext) Snapshot() (uint64, string) {
	if c.suspended.Load() {
		return 0, ""
	}
	o := c.observer.Load()
	if o == nil {
		return 0, ""
	}
	g, f := o.snapshot()
	if c.suspended.Load() {
		return 0, ""
	}
	return g, f
}

func (r *NetworkManager) nfStartWindowsDNSContext(scope *adapter.Scope) {
	c := service.FromContext[*WindowsDNSContext](r.ctx)
	if c == nil {
		return
	}
	o, err := nfNewWindowsDNSObserver(r.networkMonitor, func() []string { return nil })
	if err != nil {
		r.logger.Warn("Windows DNS observer unavailable; scoped cache bypassed: ", err)
		return
	}
	c.observer.Store(o)
	scope.Add(func() error {
		c.suspended.Store(true)
		return o.Close()
	})
}

func (r *NetworkManager) nfWindowsDNSPowerEvent(event int) {
	c := service.FromContext[*WindowsDNSContext](r.ctx)
	if c == nil {
		return
	}
	switch event {
	case winpowrprof.EVENT_SUSPEND:
		c.suspended.Store(true)
		if o := c.observer.Load(); o != nil {
			o.invalidate()
		}
	case winpowrprof.EVENT_RESUME, winpowrprof.EVENT_RESUME_AUTOMATIC:
		if o := c.observer.Load(); o != nil {
			o.invalidate()
		}
		c.suspended.Store(false)
	}
}
