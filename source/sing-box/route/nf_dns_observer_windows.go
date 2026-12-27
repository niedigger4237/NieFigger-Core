package route

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagernet/sing-tun"
)

// Candidate observer only: not yet connected to DNS cache admission.
// Route/interface/unicast notifications invalidate immediately on callback
// delivery; periodic reads catch changes without a corresponding event.
type nfWindowsDNSObserver struct {
	mu sync.Mutex
	generation uint64
	fingerprint string
	observedAt time.Time
	closed bool

	sample func() (string, error)
	poll, settle, maxAge time.Duration
	wake chan struct{}
	stop chan struct{}
	done chan struct{}
	unsubscribe func() error
	closeOnce sync.Once
	closeErr error
}

func nfNewWindowsDNSObserver(monitor tun.NetworkUpdateMonitor, owned func() []string) (*nfWindowsDNSObserver, error) {
	if monitor == nil || owned == nil {
		return nil, fmt.Errorf("Windows DNS observer requires existing network monitor and owned interface provider")
	}
	var reader nfPolicyReader
	return nfStartWindowsDNSObserver(func() (string, error) {
		return reader.sample(owned())
	}, func(invalidate func()) (func() error, error) {
		element := monitor.RegisterCallback(invalidate)
		closeAddresses, err := tun.NFRegisterWindowsDNSAddressChange(invalidate)
		if err != nil {
			monitor.UnregisterCallback(element)
			return nil, err
		}
		return func() error {
			monitor.UnregisterCallback(element)
			return closeAddresses()
		}, nil
	}, 2*time.Second, 150*time.Millisecond, 5*time.Second, reader.close)
}

func nfStartWindowsDNSObserver(sample func() (string, error), subscribe func(func()) (func() error, error), poll, settle, maxAge time.Duration, cleanup ...func()) (*nfWindowsDNSObserver, error) {
	if sample == nil || subscribe == nil || poll <= 0 || settle <= 0 || maxAge <= poll+settle {
		return nil, fmt.Errorf("invalid Windows DNS observer configuration")
	}
	o := &nfWindowsDNSObserver{
		generation: 1, sample: sample, poll: poll, settle: settle, maxAge: maxAge,
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	unsubscribe, err := subscribe(o.invalidate)
	if err != nil {
		o.mu.Lock()
		o.closed = true
		o.invalidateLocked()
		o.mu.Unlock()
		if unsubscribe != nil {
			err = errors.Join(err, unsubscribe())
		}
		return nil, err
	}
	if unsubscribe == nil {
		o.mu.Lock()
		o.closed = true
		o.invalidateLocked()
		o.mu.Unlock()
		return nil, fmt.Errorf("missing Windows DNS notification cleanup")
	}
	o.unsubscribe = unsubscribe
	go func() {
		defer close(o.done)
		for _, release := range cleanup { defer release() }
		o.run()
	}()
	o.signal()
	return o, nil
}

func (o *nfWindowsDNSObserver) invalidateLocked() {
	o.generation++
	o.fingerprint = ""
	o.observedAt = time.Time{}
}

func (o *nfWindowsDNSObserver) signal() {
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

func (o *nfWindowsDNSObserver) invalidate() {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.invalidateLocked()
	o.mu.Unlock()
	o.signal()
}

func (o *nfWindowsDNSObserver) snapshot() (uint64, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.fingerprint != "" && time.Since(o.observedAt) >= o.maxAge {
		o.invalidateLocked()
		o.signal()
	}
	return o.generation, o.fingerprint
}

func nfValidWindowsDNSFingerprint(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (o *nfWindowsDNSObserver) run() {
	ticker := time.NewTicker(o.poll)
	defer ticker.Stop()
	for {
		select {
		case <-o.stop:
			return
		case <-o.wake:
		case <-ticker.C:
		}
		o.refresh()
	}
}

func (o *nfWindowsDNSObserver) refresh() {
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	generation := o.generation
	o.mu.Unlock()

	first, err := o.sample()
	o.mu.Lock()
	if o.closed || o.generation != generation {
		o.mu.Unlock()
		return
	}
	if err != nil || !nfValidWindowsDNSFingerprint(first) {
		if o.fingerprint != "" {
			o.invalidateLocked()
		}
		o.mu.Unlock()
		return
	}
	// Poll-detected changes are fenced before the second sample, rather
	// than leaving the previous identity usable during stabilization.
	if o.fingerprint != "" && o.fingerprint != first {
		o.invalidateLocked()
		generation = o.generation
	}
	o.mu.Unlock()

	timer := time.NewTimer(o.settle)
	defer timer.Stop()
	select {
	case <-o.stop:
		return
	case <-timer.C:
	}

	o.mu.Lock()
	current := !o.closed && generation == o.generation
	o.mu.Unlock()
	if !current {
		return
	}
	second, err := o.sample()
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || o.generation != generation {
		return
	}
	if err != nil || second != first {
		if o.fingerprint != "" {
			o.invalidateLocked()
		}
		return
	}
	o.fingerprint = second
	o.observedAt = time.Now()
}

func (o *nfWindowsDNSObserver) Close() error {
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.closed = true
		o.invalidateLocked()
		close(o.stop)
		o.mu.Unlock()
		// Never wait for native callbacks while holding the state mutex.
		o.closeErr = o.unsubscribe()
		<-o.done
	})
	return o.closeErr
}
