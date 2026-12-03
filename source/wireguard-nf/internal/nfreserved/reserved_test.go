package nfreserved

import (
	"bytes"
	"testing"
)

func TestNFPatch0022ReservedBytes(t *testing.T) {
	value := Encode([3]byte{1, 2, 255})
	if value != 0xff0201 {
		t.Fatal("wrong byte order")
	}
	for kind := byte(1); kind <= 4; kind++ {
		p := []byte{kind, 0, 0, 0, 99}
		Write(p, value)
		if !bytes.Equal(p, []byte{kind, 1, 2, 255, 99}) {
			t.Fatal("wrong reserved encoding", p)
		}
		Clear(p, value)
		if !bytes.Equal(p, []byte{kind, 0, 0, 0, 99}) {
			t.Fatal("wrong reserved normalization", p)
		}
	}
}

func TestNFPatch0022ReservedDisabled(t *testing.T) {
	for _, p := range [][]byte{{}, {1, 2}, {9, 1, 2, 3}, {1, 4, 5, 6}, {4, 10, 20, 30, 99}} {
		before := bytes.Clone(p)
		WriteBuffers([][]byte{p}, 0, 0)
		Clear(p, 0)
		if !bytes.Equal(p, before) {
			t.Fatal("disabled feature changed bytes")
		}
	}
}

func TestNFPatch0022ReservedOffset(t *testing.T) {
	buf := []byte{42, 42, 42, 4, 0, 0, 0, 99}
	WriteBuffers([][]byte{nil, {1}, buf}, 3, Encode([3]byte{7, 8, 9}))
	if !bytes.Equal(buf, []byte{42, 42, 42, 4, 7, 8, 9, 99}) {
		t.Fatal("wrong payload or encapsulation prefix", buf)
	}
}
