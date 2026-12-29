package bond

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type nfShortWriter struct{}

func (nfShortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

func TestNFS56BondRequest(t *testing.T) {
	request := Request{Count: 1, Destination: Destination, DownloadRatio: 100, UploadRatio: 100}
	if !errors.Is(WriteRequest(nfShortWriter{}, &request), io.ErrShortWrite) {
		t.Error("incomplete setup accepted")
	}
	var buf bytes.Buffer
	request.Index = 1
	if err := WriteRequest(&buf, &request); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRequest(&buf); err == nil {
		t.Error("inconsistent member index accepted")
	}
}

func TestNFS56BondData(t *testing.T) {
	a, b := net.Pipe()
	c, d := net.Pipe()
	ratios := []uint8{40, 60}
	left := NewBondedConn([]net.Conn{a, c}, ratios, ratios)
	right := NewBondedConn([]net.Conn{b, d}, ratios, ratios)
	defer left.Close()
	defer right.Close()
	_ = left.SetDeadline(time.Now().Add(3 * time.Second))
	_ = right.SetDeadline(time.Now().Add(3 * time.Second))
	payload := bytes.Repeat([]byte("bond"), 20000)
	done := make(chan error, 1)
	go func() { _, err := left.Write(payload); done <- err }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(right, got); err != nil || !bytes.Equal(payload, got) {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
