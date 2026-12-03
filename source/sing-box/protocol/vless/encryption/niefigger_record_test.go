package encryption

import (
	"errors"
	"testing"
)

func TestNFPatch0013VlessRecordBounds(t *testing.T) {
	for _, n := range []int{17, 8192, 16384, 16639, 16640} {
		var header [5]byte
		EncodeHeader(header[:], n)
		if size, err := DecodeHeader(header[:]); err != nil || size != n {
			t.Fatalf("valid record %d rejected: %v", n, err)
		}
	}
	for _, n := range []int{0, 1, 16, 16641, 17000, 65535} {
		var header [5]byte
		EncodeHeader(header[:], n)
		if _, err := DecodeHeader(header[:]); !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("invalid record %d: expected ErrInvalidHeader, got %v", n, err)
		}
	}
}

func TestNFPatch0013VlessRecordHeaderType(t *testing.T) {
	for _, index := range []int{0, 1, 2} {
		var header [5]byte
		EncodeHeader(header[:], 8192)
		header[index] ^= 1
		if size, err := DecodeHeader(header[:]); size != 0 || !errors.Is(err, ErrInvalidHeader) {
			t.Fatalf("malformed header byte %d accepted: length=%d error=%v", index, size, err)
		}
	}
}
