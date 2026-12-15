package wireguard

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func protonTestData(index uint32, counter uint64) []byte {
	p := make([]byte, 48)
	binary.LittleEndian.PutUint32(p, 4)
	binary.LittleEndian.PutUint32(p[4:], index)
	binary.LittleEndian.PutUint64(p[8:], counter)
	for i := 16; i < len(p); i++ {
		p[i] = byte(i)
	}
	return p
}

func TestNFProtonTCPWireVectors(t *testing.T) {
	var tx, rx protonTCPCodec
	var stream bytes.Buffer
	p0, p1 := protonTestData(10, 0), protonTestData(10, 1)
	p2 := protonTestData(10, 5)
	p3 := protonTestData(11, 6)
	packets := [][]byte{p0, p1, p2, p3}
	headers := []uint16{48, 0x8020, 48, 48}
	for i, p := range packets {
		if err := tx.WritePacket(&stream, p); err != nil {
			t.Fatal(err)
		}
		if h := binary.BigEndian.Uint16(stream.Bytes()); h != headers[i] {
			t.Fatalf("frame %d: header %04x", i, h)
		}
		if i == 1 && !bytes.Equal(stream.Bytes()[2:], p[16:]) {
			t.Fatal("compressed payload differs")
		}
		dst := make([]byte, 128)
		n, err := rx.ReadPacket(&stream, dst)
		if err != nil || !bytes.Equal(dst[:n], p) || stream.Len() != 0 {
			t.Fatalf("frame %d: n=%d err=%v", i, n, err)
		}
	}
}

type protonShortWriter struct { bytes.Buffer }
func (w *protonShortWriter) Write(p []byte) (int, error) {
	if len(p) > 1 { p = p[:1] }
	return w.Buffer.Write(p)
}

type protonShortReader struct { io.Reader }
func (r protonShortReader) Read(p []byte) (int, error) {
	if len(p) > 1 { p = p[:1] }
	return r.Reader.Read(p)
}

func TestNFProtonTCPFragmentedStreamAndControl(t *testing.T) {
	var tx, rx protonTCPCodec
	var w protonShortWriter
	control := make([]byte, 148)
	control[0] = 1
	packets := [][]byte{protonTestData(1, 0), control, protonTestData(1, 1), protonTestData(1, 2)}
	for _, p := range packets {
		if err := tx.WritePacket(&w, p); err != nil { t.Fatal(err) }
	}
	r := protonShortReader{&w.Buffer}
	for i, p := range packets {
		dst := make([]byte, 200)
		n, err := rx.ReadPacket(r, dst)
		if err != nil || !bytes.Equal(dst[:n], p) {
			t.Fatalf("record %d: n=%d err=%v", i, n, err)
		}
	}
}

func TestNFProtonTCPInvalidRecords(t *testing.T) {
	for _, b := range [][]byte{{0x40, 1}, {0xc0, 1}, {0x80, 16}, {0, 0}, {0, 3}, {0, 4, 4, 0, 0, 0}} {
		var c protonTCPCodec
		if _, err := c.ReadPacket(bytes.NewReader(b), make([]byte, 128)); !errors.Is(err, errProtonTCPFrame) {
			t.Fatalf("malformed header %x: %v", b, err)
		}
	}
	var c protonTCPCodec
	if _, err := c.ReadPacket(bytes.NewReader([]byte{0, 4, 1}), make([]byte, 128)); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if _, err := c.ReadPacket(bytes.NewReader([]byte{0, 4}), make([]byte, 3)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	if err := c.WritePacket(io.Discard, make([]byte, protonTCPMaxPayload+1)); !errors.Is(err, errProtonTCPFrame) {
		t.Fatal(err)
	}
}

func TestNFProtonTCPNewStreamHasNoCompressionState(t *testing.T) {
	var tx protonTCPCodec
	if err := tx.WritePacket(io.Discard, protonTestData(1, 0)); err != nil { t.Fatal(err) }
	var w bytes.Buffer
	if err := tx.WritePacket(&w, protonTestData(1, 1)); err != nil { t.Fatal(err) }
	var fresh protonTCPCodec
	if _, err := fresh.ReadPacket(&w, make([]byte, 128)); !errors.Is(err, errProtonTCPFrame) {
		t.Fatal("compressed record accepted without connection state", err)
	}
	w.Reset()
	if err := fresh.WritePacket(&w, protonTestData(1, 1)); err != nil { t.Fatal(err) }
	if binary.BigEndian.Uint16(w.Bytes()) != 48 { t.Fatal("fresh stream compressed first record") }
}
