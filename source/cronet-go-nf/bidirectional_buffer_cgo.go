//go:build !with_purego

package cronet

// #include <stdlib.h>
// #include <stdbool.h>
// #include <bidirectional_stream_c.h>
import "C"

import (
	"math"
	"sync"
	"unsafe"
)

// Cronet's WrappedIOBuffer is non-owning. Use C memory for bytes that survive
// the CGO call. Keep the Go slice only for copying back on read completion.
type nativeStreamBuffers struct {
	mu       sync.Mutex
	started  bool
	terminal bool
	read     *C.char
	readInto []byte
	writes   map[*C.char]struct{}
}

func nativeStream(ptr uintptr) *C.bidirectional_stream {
	return (*C.bidirectional_stream)(unsafe.Pointer(ptr))
}

func nativeStreamEntry(ptr uintptr) *bidirectionalStreamEntry {
	bidirectionalStreamAccess.RLock()
	defer bidirectionalStreamAccess.RUnlock()
	return bidirectionalStreamMap[ptr]
}

func (e *bidirectionalStreamEntry) submit(ptr uintptr, buffer []byte, write, endOfStream bool) int {
	if len(buffer) == 0 || len(buffer) > math.MaxInt32 {
		return 0
	}
	b := e.nativeBuffers
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.started || b.terminal || e.destroyed.Load() || (!write && b.read != nil) {
		return 0
	}
	var data *C.char
	if write {
		data = (*C.char)(C.CBytes(buffer))
		if C.bidirectional_stream_write(nativeStream(ptr), data, C.int(len(buffer)), C.bool(endOfStream)) != 0 {
			if b.writes == nil {
				b.writes = make(map[*C.char]struct{})
			}
			b.writes[data] = struct{}{}
			return 1
		}
	} else {
		data = (*C.char)(C.malloc(C.size_t(len(buffer))))
		if C.bidirectional_stream_read(nativeStream(ptr), data, C.int(len(buffer))) != 0 {
			b.read = data
			b.readInto = buffer
			return 1
		}
	}
	C.free(unsafe.Pointer(data))
	return 0
}

func (b *nativeStreamBuffers) readComplete(data *C.char, size int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if data == nil || b.read != data || size < 0 || size > len(b.readInto) {
		return false
	}
	copy(b.readInto, unsafe.Slice((*byte)(unsafe.Pointer(data)), size))
	C.free(unsafe.Pointer(data))
	b.read = nil
	b.readInto = nil
	return true
}

func (b *nativeStreamBuffers) writeComplete(data *C.char) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.writes[data]; !exists {
		return false
	}
	delete(b.writes, data)
	C.free(unsafe.Pointer(data))
	return true
}

// The pinned H2 and QUIC implementations detach their I/O and invalidate
// callbacks before reporting failure. Cancellation destroys the underlying
// net stream before notifying us. At these points no I/O can access the C bytes.
// The adapter can still hold a non-owning WrappedIOBuffer until destruction.
func (b *nativeStreamBuffers) finish() {
	b.terminal = true
	if b.read != nil {
		C.free(unsafe.Pointer(b.read))
		b.read = nil
		b.readInto = nil
	}
	for data := range b.writes {
		C.free(unsafe.Pointer(data))
	}
	b.writes = nil
}

func (b *nativeStreamBuffers) destroy(ptr uintptr) bool {
	result := C.bidirectional_stream_destroy(nativeStream(ptr)) == 0
	cleanupBidirectionalStream(ptr)
	return result
}

const nativeStreamTracksBuffers = true
