package multiplex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"
)

func newTestSessions(t *testing.T) (*Session, *Session) {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
	})
	deadline := time.Now().Add(10 * time.Second)
	for _, conn := range []net.Conn{clientConn, serverConn} {
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}

	client, err := NewClientSession(clientConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	server, err := NewServerSession(serverConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return client, server
}

func openTestStream(t *testing.T, client, server *Session, label string) (*stream, *stream) {
	t.Helper()
	writer, err := client.OpenStream([]byte(label))
	if err != nil {
		t.Fatal(err)
	}
	reader, payload, err := server.AcceptStream()
	if err != nil {
		t.Fatal(err)
	}
	if string(payload) != label {
		t.Fatalf("accept payload: got %q, want %q", payload, label)
	}
	return writer.(*stream), reader.(*stream)
}

// A transfer can exceed the queue limit in total as long as the unread data
// stays below it. An echo acknowledges each chunk before the next is sent.
func TestSession_LargeTransferBackpressure(t *testing.T) {
	client, server := newTestSessions(t)
	sender, receiver := openTestStream(t, client, server, "large transfer")
	const total = 12 * 1024 * 1024
	const chunkSize = maxDataPayload
	payload := bytes.Repeat([]byte{0x5a}, chunkSize)

	done := make(chan error, 1)
	go func() {
		n, err := io.Copy(receiver, receiver)
		if err == nil && n != total {
			err = fmt.Errorf("echoed %d bytes, want %d", n, total)
		}
		if closeErr := receiver.CloseWrite(); err == nil {
			err = closeErr
		}
		done <- err
	}()

	echo := make([]byte, chunkSize)
	for offset := 0; offset < total; offset += chunkSize {
		binary.BigEndian.PutUint64(payload, uint64(offset))
		if n, err := sender.Write(payload); err != nil || n != len(payload) {
			t.Fatalf("write at %d: n=%d err=%v", offset, n, err)
		}
		if _, err := io.ReadFull(sender, echo); err != nil || !bytes.Equal(payload, echo) {
			t.Fatalf("echo at %d: mismatched or incomplete payload, err=%v", offset, err)
		}
	}
	if err := sender.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := sender.Read(echo); n != 0 || err != io.EOF {
		t.Fatalf("read past echoed payload: n=%d err=%v", n, err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSession_ReceiveQueueOverflowIsolatesStream(t *testing.T) {
	client, server := newTestSessions(t)
	slowSender, slowReceiver := openTestStream(t, client, server, "slow")
	otherSender, otherReceiver := openTestStream(t, client, server, "other")
	exchange := func(message byte) {
		t.Helper()
		if _, err := otherSender.Write([]byte{message}); err != nil {
			t.Fatal(err)
		}
		var received [1]byte
		if _, err := io.ReadFull(otherReceiver, received[:]); err != nil || received[0] != message {
			t.Fatalf("unrelated stream: got %v, err=%v", received, err)
		}
	}

	queued := bytes.Repeat([]byte{0xa5}, maxQueuedBytesPerStream)
	if n, err := slowSender.Write(queued); err != nil || n != len(queued) {
		t.Fatalf("fill exactly to the queue limit: n=%d err=%v", n, err)
	}
	// Demux dispatches in order, so this confirms the full queue was admitted.
	exchange(1)
	slowReceiver.mu.Lock()
	queuedBytes, closed := slowReceiver.queuedBytes, slowReceiver.closed
	slowReceiver.mu.Unlock()
	if queuedBytes != maxQueuedBytesPerStream || closed {
		t.Fatalf("full queue: bytes=%d closed=%t", queuedBytes, closed)
	}

	if n, err := slowSender.Write([]byte{0xff}); err != nil || n != 1 {
		t.Fatalf("send frame that exceeds the queue limit: n=%d err=%v", n, err)
	}
	exchange(2)
	var data [1]byte
	if n, err := slowSender.Read(data[:]); n != 0 || err == nil || err.Error() != errMuxReceiveQueueFull.Error() {
		t.Fatalf("reset notification: n=%d err=%v", n, err)
	}
	// A frame decoded in the reverse direction proves reset dispatch finished.
	if _, err := otherReceiver.Write([]byte{4}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(otherSender, data[:]); err != nil || data[0] != 4 {
		t.Fatalf("reverse traffic after reset: got %v, err=%v", data, err)
	}
	if client.getStream(slowSender.id) != nil || server.getStream(slowReceiver.id) != nil {
		t.Fatal("reset stream remains registered")
	}

	got, err := io.ReadAll(slowReceiver)
	if !errors.Is(err, errMuxReceiveQueueFull) || !bytes.Equal(got, queued) {
		t.Fatalf("drain admitted bytes before reporting reset: n=%d err=%v", len(got), err)
	}
	slowReceiver.mu.Lock()
	remaining := slowReceiver.queuedBytes
	hasBuffers := len(slowReceiver.readBuf) != 0 || len(slowReceiver.queue) != 0
	slowReceiver.mu.Unlock()
	if remaining != 0 || hasBuffers {
		t.Fatalf("reset stream retained receive buffers after drain: bytes=%d buffers=%t", remaining, hasBuffers)
	}
	exchange(3)
}

func TestSession_CloseUnblocksStreamRead(t *testing.T) {
	for _, closeSession := range []bool{false, true} {
		name := "stream"
		if closeSession {
			name = "session"
		}
		t.Run(name, func(t *testing.T) {
			client, server := newTestSessions(t)
			_, receiver := openTestStream(t, client, server, name)
			reading := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				close(reading)
				var data [1]byte
				_, err := receiver.Read(data[:])
				done <- err
			}()
			<-reading
			closeEndpoint := receiver.Close
			if closeSession {
				closeEndpoint = server.Close
			}
			if err := closeEndpoint(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, io.ErrClosedPipe) {
					t.Fatalf("read after close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("close did not unblock read")
			}
		})
	}
}

func TestSession_TransportDeadlinesEndPendingIO(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		client, server := newTestSessions(t)
		receiver, _ := openTestStream(t, client, server, "read deadline")
		if err := client.conn.SetReadDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		var data [1]byte
		n, err := receiver.Read(data[:])
		var timeout net.Error
		if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("read past transport deadline: n=%d err=%v", n, err)
		}
	})

	t.Run("write", func(t *testing.T) {
		client, server := newTestSessions(t)
		sender, _ := openTestStream(t, client, server, "write deadline")
		if err := client.conn.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		n, err := sender.Write([]byte{1})
		var timeout net.Error
		if n != 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("write past transport deadline: n=%d err=%v", n, err)
		}
	})
}
