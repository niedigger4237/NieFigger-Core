package device

import (
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
)

// RandomTrailers makes handshake lengths non-exact. If the preliminary
// classifier found a handshake at another S offset, check whether the
// actual S4 header and a live transport key authenticate the datagram.
// Do not globally reorder packet types: legitimate handshakes can also
// contain bytes that resemble H4. The usual decryption/replay pipeline
// still owns acceptance, counters and endpoint updates.
func (d *Device) nfClassifyIncoming(packet, typeHash []byte, protected bool) (int, uint32, uint32) {
	size, kind, padding := d.DeterminePacketTypeAndPadding(packet, typeHash)
	if d.randomTrailers.Load() && (kind == MessageInitiationType || kind == MessageResponseType || kind == MessageCookieReplyType) {
		if actual, ok := d.nfAuthenticatedTransportPadding(packet, typeHash, protected); ok {
			return MessageTransportSize, MessageTransportType, actual
		}
	}
	return size, kind, padding
}

func (d *Device) nfAuthenticatedTransportPadding(packet, typeHash []byte, protected bool) (uint32, bool) {
	padding := d.paddings.transport.Load()
	if uint64(padding)+MessageTransportSize > uint64(len(packet)) {
		return 0, false
	}
	transport := packet[padding:]
	var header [MessageTransportHeaderSize]byte
	applyHash(header[:4], transport[:4], typeHash)
	types := d.headers.transport.Load()
	if !types.Contains(binary.LittleEndian.Uint32(header[:4])) {
		return 0, false
	}
	copy(header[:], transport[:MessageTransportHeaderSize])
	if protected {
		// A fresh cipher keeps the primary receive cipher and the original
		// packet untouched, including when authentication fails.
		cipher, err := d.HeaderProtectionCipher(packet[:HeaderCipherNonceSize])
		if err != nil || cipher == nil {
			return 0, false
		}
		cipher.XORKeyStream(header[:], header[:])
		if !types.Contains(binary.LittleEndian.Uint32(header[:4])) {
			return 0, false
		}
	}
	receiver := binary.LittleEndian.Uint32(header[MessageTransportOffsetReceiver:MessageTransportOffsetCounter])
	counter := binary.LittleEndian.Uint64(header[MessageTransportOffsetCounter:])
	entry := d.indexTable.Lookup(receiver)
	keypair := entry.keypair
	if entry.peer == nil || keypair == nil || keypair.receive == nil ||
		counter >= RejectAfterMessages || sinceIncludingSleep(keypair.created) > d.keychainExpireTime() {
		return 0, false
	}
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	// This exceptional path authenticates without consuming replay state or
	// modifying packet memory. Normal transport handling rechecks the key
	// and decrypts as usual. A bad tag falls back to handshake processing.
	if _, err := keypair.receive.Open(nil, nonce[:], transport[MessageTransportOffsetContent:], nil); err != nil {
		return 0, false
	}
	return padding, true
}
