// Package diagnostics connects the experimental observer to the existing
// read-only NF Core diagnostic provider interfaces. It does not manage sessions.
package diagnostics

import (
	"reflect"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/nfsessionobserver"
)

// Result contains a value copy if it was available and accepted at the
// completion of this read. Accepted refers to the observer's local ledger,
// not connectivity. A later read or reset may supersede it.
type Result[T any] struct {
	Accepted bool
	Value    *T
}

// Reader tracks the freshness of independently sampled diagnostic results.
// Construct it using NewReader. Provider calls run synchronously on the
// caller's goroutine, outside all observer locks.
type Reader struct {
	observer *nfsessionobserver.Observer
}

func NewReader(maxAge time.Duration) (*Reader, error) {
	observer, err := nfsessionobserver.New(maxAge)
	if err != nil {
		return nil, err
	}
	return &Reader{observer: observer}, nil
}

// ReadMASQUE calls only the passive status getter, without selecting or
// starting an outbound. A cancelled/connecting status is still an observation.
func (r *Reader) ReadMASQUE(provider adapter.NFMasqueSessionStatusProvider) Result[adapter.NFMasqueSessionStatus] {
	return read(r.observer, nfsessionobserver.MASQUE, func() *adapter.NFMasqueSessionStatus {
		if nilProvider(provider) {
			return nil
		}
		value := provider.NFMasqueSessionStatus()
		if value.State == "" {
			return nil
		}
		return &value
	})
}

// ReadWireGuard calls only the passive aggregate status getter. Partial
// snapshots and transport_not_ready are still observations, not network proofs.
func (r *Reader) ReadWireGuard(provider adapter.NFWireGuardSessionStatusProvider) Result[adapter.NFWireGuardSessionStatus] {
	return read(r.observer, nfsessionobserver.WireGuard, func() *adapter.NFWireGuardSessionStatus {
		if nilProvider(provider) {
			return nil
		}
		value := provider.NFWireGuardSessionStatus()
		if value.Status == "" {
			return nil
		}
		return &value
	})
}

// Snapshot copies the local freshness ledger. No connection state or exit
// address can be inferred from its Present state.
func (r *Reader) Snapshot() nfsessionobserver.Report {
	return r.observer.Snapshot()
}

// Reset forgets the given local observation without acting on its provider.
func (r *Reader) Reset(source nfsessionobserver.Source) error {
	return r.observer.Reset(source)
}

func read[T any](observer *nfsessionobserver.Observer, source nfsessionobserver.Source, get func() *T) Result[T] {
	ticket, err := observer.Begin(source)
	if err != nil {
		return Result[T]{}
	}
	value := get()
	if !observer.Complete(ticket, value != nil) {
		return Result[T]{}
	}
	return Result[T]{Accepted: true, Value: value}
}

// Optional providers can be nil interfaces or typed nil pointers. The reader
// deliberately treats either as absent without invoking a method.
func nilProvider(provider any) bool {
	if provider == nil {
		return true
	}
	value := reflect.ValueOf(provider)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	default:
		return false
	}
}
