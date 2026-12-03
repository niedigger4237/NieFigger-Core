// Copyright 2026, Asterisk4Magisk contributors
// SPDX-License-Identifier: LGPL-3.0

package flowmeta

import (
	"container/list"
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// RelaySession binds one local UDP relay generation to an original socket.
// Key is an internal cache ID, not a routable or exposed client address.
type RelaySession struct {
	Key, Relay, Original netip.AddrPort
	UID uint32
}

type relayEntry struct {
	session *RelaySession
	last time.Time
}

// RelayTable bounds the number of associations and assigns non-reused keys
// even if a local UDP port is recycled. Full-cone traffic may vary destination.
type RelayTable struct {
	mu sync.Mutex
	capacity int
	idle time.Duration
	next uint64
	entries map[netip.AddrPort]*list.Element
	lru list.List
}

func NewRelayTable(capacity int, idle time.Duration) *RelayTable {
	if capacity <= 0 || idle <= 0 {
		panic("invalid relay table limits")
	}
	return &RelayTable{capacity: capacity, idle: idle, entries: make(map[netip.AddrPort]*list.Element)}
}

func (t *RelayTable) remove(element *list.Element) {
	delete(t.entries, element.Value.(*relayEntry).session.Relay)
	t.lru.Remove(element)
}

func (t *RelayTable) Get(relay, original netip.AddrPort, uid uint32, now time.Time) *RelaySession {
	if !relay.IsValid() || !relay.Addr().IsLoopback() || relay.Port() == 0 || !original.IsValid() || original.Port() == 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if element := t.entries[relay]; element != nil {
		entry := element.Value.(*relayEntry)
		if now.Sub(entry.last) < t.idle && entry.session.Original == original && entry.session.UID == uid {
			entry.last = now
			t.lru.MoveToFront(element)
			return entry.session
		}
		t.remove(element)
	}
	for element := t.lru.Back(); element != nil; element = t.lru.Back() {
		if len(t.entries) < t.capacity && now.Sub(element.Value.(*relayEntry).last) < t.idle {
			break
		}
		t.remove(element)
	}
	t.next++
	var key [16]byte
	key[0] = 0xfd
	binary.BigEndian.PutUint64(key[8:], t.next)
	session := &RelaySession{Key: netip.AddrPortFrom(netip.AddrFrom16(key), 1), Relay: relay, Original: original, UID: uid}
	t.entries[relay] = t.lru.PushFront(&relayEntry{session: session, last: now})
	return session
}

func (t *RelayTable) Valid(session *RelaySession, now time.Time) bool {
	if session == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	element := t.entries[session.Relay]
	if element == nil {
		return false
	}
	entry := element.Value.(*relayEntry)
	return entry.session == session && now.Sub(entry.last) < t.idle
}

// PurgeExpired releases idle entries even if no more datagrams arrive.
// The generation counter remains monotonic and live sessions are untouched.
func (t *RelayTable) PurgeExpired(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for element := t.lru.Back(); element != nil; element = t.lru.Back() {
		if now.Sub(element.Value.(*relayEntry).last) < t.idle {
			break
		}
		t.remove(element)
	}
}

func (t *RelayTable) Clear() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.entries)
	t.lru.Init()
	// Do not reset the generation counter: in-flight NAT entries may still close.
}
