package device

import (
	"bytes"
	"testing"
)

func TestNFPatch0022ReservedDeviceBuffers(t *testing.T) {
	d := &Device{}
	offset := MessageEncapsulatingTransportSize
	p := make([]byte, offset+5)
	for i := 0; i < offset; i++ { p[i] = 99 }
	copy(p[offset:], []byte{1,0,0,0,42})
	original := bytes.Clone(p)
	d.nfWriteReservedBuffers([][]byte{p})
	if !bytes.Equal(p, original) { t.Fatal("disabled reserved changed packet") }
	d.SetNieFiggerReserved([3]byte{1,2,255})
	d.nfWriteReservedBuffers([][]byte{nil,p})
	if !bytes.Equal(p[:offset], original[:offset]) || !bytes.Equal(p[offset:], []byte{1,1,2,255,42}) { t.Fatal("reserved corrupted packet") }
	nfClearReserved(p[offset:], d.nfReserved.Load())
	if !bytes.Equal(p, original) { t.Fatal("receive normalization changed packet") }
}
