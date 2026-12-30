// SPDX-License-Identifier: MIT

package device

import "sync/atomic"

// NFDetourRX is an optional, per-receive-loop accounting sink for a single
// protected handover. The bind supplies a different sink for each source.
// No endpoint, key, packet, replay counter or per-peer handle crosses this API.
type NFDetourRX struct {
	Done                                                                 atomic.Bool
	Queued, Rejected, Accepted, Keepalive, Allowed, Written, WriteErrors atomic.Uint64
}

type nfDetourObserver interface {
	NFDetourReceive(index int) *NFDetourRX
}
