package xhttp

// upload_queue is a specialized priorityqueue + channel to reorder generic
// packets by a sequence number

import (
	"container/heap"
	"io"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"
)

type Packet struct {
	Reader  io.ReadCloser
	Payload []byte
	Seq     uint64
}

type uploadQueue struct {
	reader        io.ReadCloser
	nomore        bool
	pushedPackets chan Packet
	done          chan struct{}
	heap          uploadHeap
	nextSeq       uint64
	closed        bool
	maxPackets    int

	mtx     sync.Mutex
	senders sync.WaitGroup
}

func NewUploadQueue(maxPackets int) *uploadQueue {
	return &uploadQueue{
		pushedPackets: make(chan Packet, maxPackets),
		done:          make(chan struct{}),
		heap:          uploadHeap{},
		nextSeq:       0,
		closed:        false,
		maxPackets:    maxPackets,
	}
}

func (h *uploadQueue) Push(p Packet) error {
	h.mtx.Lock()
	if h.closed {
		h.mtx.Unlock()
		return E.New("packet queue closed")
	}
	if h.nomore {
		h.mtx.Unlock()
		return E.New("h.reader already exists")
	}
	if p.Reader != nil {
		h.nomore = true
	}
	h.senders.Add(1)
	h.mtx.Unlock()
	defer h.senders.Done()
	select {
	case h.pushedPackets <- p:
		return nil
	case <-h.done:
		return E.New("packet queue closed")
	}
}

func (h *uploadQueue) Close() error {
	h.mtx.Lock()
	if h.closed {
		h.mtx.Unlock()
		return nil
	}
	h.closed = true
	close(h.done)
	reader := h.reader
	h.reader = nil
	h.heap = nil
	h.mtx.Unlock()

	// A sender admitted before Close may still win its send against done.
	// Wait until the last such send has resolved before draining the channel.
	h.senders.Wait()

	for {
		select {
		case p := <-h.pushedPackets:
			if p.Reader != nil {
				p.Reader.Close()
			}
		default:
			if reader != nil {
				return reader.Close()
			}
			return nil
		}
	}
}

func (h *uploadQueue) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	h.mtx.Lock()
	for !h.closed {
		if reader := h.reader; reader != nil {
			h.mtx.Unlock()
			return reader.Read(b)
		}
		if len(h.heap) > 0 && h.heap[0].Seq <= h.nextSeq {
			packet := heap.Pop(&h.heap).(Packet)
			if packet.Seq < h.nextSeq {
				continue
			}
			n := copy(b, packet.Payload)
			if n < len(packet.Payload) {
				packet.Payload = packet.Payload[n:]
				heap.Push(&h.heap, packet)
			} else {
				h.nextSeq++
			}
			if n == 0 {
				continue
			}
			h.mtx.Unlock()
			return n, nil
		}
		if len(h.heap) > h.maxPackets {
			h.mtx.Unlock()
			return 0, E.New("packet queue is too large")
		}
		h.mtx.Unlock()
		select {
		case packet := <-h.pushedPackets:
			h.mtx.Lock()
			if h.closed {
				h.mtx.Unlock()
				if packet.Reader != nil {
					packet.Reader.Close()
				}
				return 0, io.EOF
			}
			if packet.Reader != nil {
				if len(h.heap) != 0 {
					h.mtx.Unlock()
					packet.Reader.Close()
					return 0, E.New("stream upload during packet reassembly")
				}
				h.reader = packet.Reader
			} else {
				heap.Push(&h.heap, packet)
			}
		case <-h.done:
			return 0, io.EOF
		}
	}
	h.mtx.Unlock()
	return 0, io.EOF
}

// heap code directly taken from https://pkg.go.dev/container/heap
type uploadHeap []Packet

func (h uploadHeap) Len() int           { return len(h) }
func (h uploadHeap) Less(i, j int) bool { return h[i].Seq < h[j].Seq }
func (h uploadHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }

func (h *uploadHeap) Push(x any) {
	// Push and Pop use pointer receivers because they modify the slice's length,
	// not just its contents.
	*h = append(*h, x.(Packet))
}

func (h *uploadHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	old[n-1] = Packet{}
	*h = old[0 : n-1]
	return x
}
