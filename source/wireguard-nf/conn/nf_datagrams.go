// SPDX-License-Identifier: MIT

package conn

import (
	"io"

	M "github.com/sagernet/sing/common/metadata"
	"golang.org/x/net/ipv6"
)

// A short output buffer must never turn a datagram into a shorter valid
// packet. Drop truncated kernel messages, including incomplete GRO metadata.
func unpackDatagrams(msgs []ipv6.Message, gro bool, bufs [][]byte, sizes []int, eps []Endpoint) (int, error) {
	n := 0
	for i := range msgs {
		msg := &msgs[i]
		if msg.N < 0 || msg.N > len(msg.Buffers[0]) || msg.NN < 0 || msg.NN > len(msg.OOB) {
			return 0, io.ErrShortBuffer
		}
		if msg.N == 0 || truncatedDatagram(msg.Flags) {
			if !gro {
				sizes[n] = 0
				eps[n] = nil
				n++
			}
			continue
		}
		control := msg.OOB[:msg.NN]
		step := msg.N
		if gro {
			size, err := getGSOSize(control)
			if err != nil {
				return 0, err
			}
			if size > 0 {
				step = size
			}
			if (msg.N+step-1)/step > udpSegmentMaxDatagrams {
				return 0, io.ErrShortBuffer
			}
		}
		for start := 0; start < msg.N; start += step {
			end := min(start+step, msg.N)
			if n >= len(bufs) || end-start > len(bufs[n]) {
				return 0, io.ErrShortBuffer
			}
			if gro {
				copy(bufs[n], msg.Buffers[0][start:end])
			}
			sizes[n] = end - start
			ep := &StdNetEndpoint{AddrPort: M.AddrPortFromNet(msg.Addr)}
			getSrcFromControl(control, ep)
			eps[n] = ep
			n++
		}
	}
	return n, nil
}
