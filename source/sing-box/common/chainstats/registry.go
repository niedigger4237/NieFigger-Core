package chainstats

import (
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/bufio"
)

const maxCounters = 1024

// A registry belongs to one Box. Sources have distinct accounting boundaries
// (routed payload, datagrams or native peer bytes); never add them to routed totals.
type Registry struct {
	mu sync.Mutex
	counters map[string]*Counter
	readers map[string]*Reader
}

type Counter struct {
	rx atomic.Int64
	tx atomic.Int64
}

type Bytes struct {
	RX int64 `json:"rx"`
	TX int64 `json:"tx"`
}

func NewRegistry() *Registry { return &Registry{} }

// Register only explicit configuration-time keys. Never allocate from a request.
func (r *Registry) Register(key string) *Counter {
	if key == "" || len(key) > 512 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.counters[key]; c != nil {
		return c
	}
	if r.readers[key] != nil || len(r.counters)+len(r.readers) >= maxCounters {
		return nil
	}
	if r.counters == nil {
		r.counters = make(map[string]*Counter)
	}
	c := new(Counter)
	r.counters[key] = c
	return c
}

// Reader is an immutable registration token. A stale close cannot unregister
// a newer owner of the same key. Callbacks must be safe for concurrent snapshots.
type Reader struct {
	read func() Bytes
}

// RegisterReader exposes existing endpoint-owned counters without wrapping I/O.
func (r *Registry) RegisterReader(key string, read func() Bytes) *Reader {
	if key == "" || len(key) > 512 || read == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.counters[key] != nil || r.readers[key] != nil || len(r.counters)+len(r.readers) >= maxCounters {
		return nil
	}
	if r.readers == nil {
		r.readers = make(map[string]*Reader)
	}
	reader := &Reader{read: read}
	r.readers[key] = reader
	return reader
}

func (r *Registry) UnregisterReader(key string, owner *Reader) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if owner != nil && r.readers[key] == owner {
		delete(r.readers, key)
	}
}

func (r *Registry) Snapshot() map[string]Bytes {
	r.mu.Lock()
	result := make(map[string]Bytes, len(r.counters)+len(r.readers))
	for key, c := range r.counters {
		result[key] = Bytes{RX: c.rx.Load(), TX: c.tx.Load()}
	}
	readers := make(map[string]*Reader, len(r.readers))
	for key, reader := range r.readers {
		readers[key] = reader
	}
	r.mu.Unlock()
	// Never acquire a device peer-map lock while holding registry.mu.
	// In-flight snapshots may read an old owner, but do not retain its key
	// in later snapshots. The callback captures a stable device pointer.
	for key, reader := range readers {
		result[key] = reader.read()
	}
	return result
}

// Routed tracking counts inbound reads as TX and inbound writes as RX.
func (c *Counter) RoutedCounters() (tx, rx *atomic.Int64) { return &c.tx, &c.rx }
func (c *Counter) AddTX(n int64) { if n > 0 { c.tx.Add(n) } }
func (c *Counter) AddRX(n int64) { if n > 0 { c.rx.Add(n) } }

func (c *Counter) Conn(conn net.Conn) net.Conn {
	if c == nil || conn == nil {
		return conn
	}
	// Retain sing's extended/vectorised I/O and counter-aware copy paths.
	return bufio.NewInt64CounterConn(conn, []*atomic.Int64{&c.rx}, []*atomic.Int64{&c.tx})
}

func (c *Counter) Packet(conn net.PacketConn) net.PacketConn {
	if c == nil || conn == nil {
		return conn
	}
	// Explicit experimental opt-in only. The normal net.PacketConn interface
	// is preserved; optimized concrete UDP/batch interfaces need integration
	// validation before the Android app enables this on WireGuard/QUIC paths.
	return &packetCounter{PacketConn: conn, counter: c}
}

type packetCounter struct {
	net.PacketConn
	counter *Counter
}

func (p *packetCounter) ReadFrom(b []byte) (n int, addr net.Addr, err error) {
	n, addr, err = p.PacketConn.ReadFrom(b)
	if n > 0 {
		p.counter.rx.Add(int64(n))
	}
	return
}

func (p *packetCounter) WriteTo(b []byte, addr net.Addr) (n int, err error) {
	n, err = p.PacketConn.WriteTo(b, addr)
	if n > 0 {
		p.counter.tx.Add(int64(n))
	}
	return
}
