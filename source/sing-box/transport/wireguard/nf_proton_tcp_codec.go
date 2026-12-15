package wireguard

import (
	"encoding/binary"
	"errors"
	"io"
)

// Proton's WireGuard TCP framing is interoperable with its TunSafe-derived
// transport. Reference (GPL-3.0-or-later):
// https://github.com/ProtonVPN/wireguard-go/blob/8338bafb983efb9c2541eb5b68537fccdb204654/conn/tcp_tls_utils.go
// This implementation has independent per-direction state and bounded reads.
// A codec belongs to one TCP connection. On any I/O or framing error the
// caller must discard the stream and codec together.
const (
	protonTCPMaxPayload = 0x3fff
	protonTCPDataHeader = 16
	protonTCPFull = 0
	protonTCPCompressed = 2
)

var errProtonTCPFrame = errors.New("proton tcp: invalid frame")

type protonTCPState struct {
	prefix [8]byte
	counter uint64
	valid bool
}

type protonTCPCodec struct {
	tx protonTCPState
	rx protonTCPState
	// Reused under the stream TX lock; independent of RX state.
	txFrame []byte
}

func protonTCPIsData(p []byte) bool {
	return len(p) >= 4 && binary.LittleEndian.Uint32(p[:4]) == 4
}

func (c *protonTCPCodec) WritePacket(w io.Writer, p []byte) error {
	if len(p) < 4 || len(p) > protonTCPMaxPayload || (protonTCPIsData(p) && len(p) < 32) {
		return errProtonTCPFrame
	}
	next := c.tx
	kind := uint16(protonTCPFull)
	payload := p
	if protonTCPIsData(p) {
		var prefix [8]byte
		copy(prefix[:], p[:8])
		counter := binary.LittleEndian.Uint64(p[8:16])
		if next.valid && next.prefix == prefix && next.counter != ^uint64(0) && counter == next.counter+1 {
			kind = protonTCPCompressed
			payload = p[protonTCPDataHeader:]
		}
		next = protonTCPState{prefix: prefix, counter: counter, valid: true}
	} else {
		// Force the next data record to carry a full header after control
		// traffic, so peer and sender cannot disagree about implicit counters.
		next.valid = false
	}
	// Match Proton's normal write boundary: send the complete TunSafe record
	// in one Write when possible. TCP may still split or coalesce segments.
	// Keep the existing short-write loop and commit state only on success.
	frameSize := 2 + len(payload)
	if cap(c.txFrame) < frameSize {
		c.txFrame = make([]byte, frameSize)
	} else {
		c.txFrame = c.txFrame[:frameSize]
	}
	binary.BigEndian.PutUint16(c.txFrame[:2], kind<<14|uint16(len(payload)))
	copy(c.txFrame[2:], payload)
	if err := protonTCPWriteAll(w, c.txFrame); err != nil {
		return err
	}
	c.tx = next
	return nil
}

func (c *protonTCPCodec) ReadPacket(r io.Reader, dst []byte) (int, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, err
	}
	h := binary.BigEndian.Uint16(header[:])
	kind, size := h>>14, int(h&protonTCPMaxPayload)
	next := c.rx
	offset := 0
	switch kind {
	case protonTCPFull:
		if size < 4 {
			return 0, errProtonTCPFrame
		}
	case protonTCPCompressed:
		if !next.valid || size < 16 {
			return 0, errProtonTCPFrame
		}
		offset = protonTCPDataHeader
	default:
		return 0, errProtonTCPFrame
	}
	if len(dst) < size+offset {
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(r, dst[offset:offset+size]); err != nil {
		return 0, err
	}
	if kind == protonTCPCompressed {
		copy(dst[:8], next.prefix[:])
		binary.LittleEndian.PutUint64(dst[8:16], next.counter)
	} else if protonTCPIsData(dst[:size]) {
		if size < 32 {
			return 0, errProtonTCPFrame
		}
		copy(next.prefix[:], dst[:8])
		next.counter = binary.LittleEndian.Uint64(dst[8:16])
		next.valid = true
	}
	// The reference decoder advances the implicit receive counter for
	// each record, including an uncompressed control record.
	if next.valid {
		if next.counter == ^uint64(0) {
			next.valid = false
		} else {
			next.counter++
		}
	}
	c.rx = next
	return size+offset, nil
}

func protonTCPWriteAll(w io.Writer, p []byte) error {
	for len(p) != 0 {
		n, err := w.Write(p)
		if n < 0 || n > len(p) {
			return io.ErrShortWrite
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}
