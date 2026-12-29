package cronet

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"testing/iotest"

	N "github.com/sagernet/sing/common/network"
)

type paddingTestConn struct {
	net.Conn
	reader io.Reader
}

func (c *paddingTestConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

func TestNaiveLastPaddingReaderHandoff(t *testing.T) {
	for _, tc := range []struct {
		name string
		tail []byte
		raw  string
	}{
		{name: "fragmented padding then raw data", tail: []byte{0xcc, 0xdd, 'x', 'y', 'z'}, raw: "xyz"},
		{name: "EOF in padding", tail: []byte{0xcc}},
		{name: "EOF after padding", tail: []byte{0xcc, 0xdd}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire []byte
			for i := 0; i < paddingCount-1; i++ {
				wire = append(wire, 0, 1, 0, byte('a'+i))
			}
			wire = append(wire, 0, 3, 2, 'A', 'B', 'C')
			wire = append(wire, tc.tail...)
			upstream := &paddingTestConn{reader: iotest.OneByteReader(bytes.NewReader(wire))}
			conn := &naiveConn{Conn: upstream}

			padded := make([]byte, paddingCount-1+3)
			if _, err := io.ReadFull(conn, padded); err != nil || string(padded) != "abcdefgABC" {
				t.Fatalf("framed payload = %q, err = %v", padded, err)
			}
			// A copying loop can re-evaluate reader replacement at this boundary.
			reader := N.UnwrapReader(conn)
			var first [1]byte
			n, err := reader.Read(first[:])
			if tc.raw == "" {
				if n != 0 || !(errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
					t.Fatalf("padding EOF: read %d bytes, err = %v", n, err)
				}
				if conn.ReaderReplaceable() != (len(tc.tail) == 2) {
					t.Fatalf("unexpected handoff state after EOF: %v", conn.ReaderReplaceable())
				}
				return
			}
			if n != 1 || err != nil || first[0] != tc.raw[0] {
				t.Fatalf("first byte after handoff = %x, n = %d, err = %v", first[0], n, err)
			}
			if N.UnwrapReader(conn) != upstream {
				t.Fatal("reader did not become replaceable after consuming padding")
			}
			raw, err := io.ReadAll(N.UnwrapReader(conn))
			if err != nil || string(raw) != tc.raw[1:] {
				t.Fatalf("raw payload = %q, err = %v", raw, err)
			}
		})
	}
}
