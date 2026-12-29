package failover

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

type dial func() (net.Conn, error)

type failoverConn struct {
	net.Conn
	ctx     context.Context
	dial    dial
	onClose func()

	readIndex    uint32
	readBuffer   *bytes.Buffer
	writeIndex   uint32
	writeBuffers [BufferSize][]byte

	await    chan struct{}
	awaitMtx sync.Mutex

	terminal context.Context
	finish   context.CancelCauseFunc
	readMu   sync.Mutex
	writeMu  sync.Mutex

	once sync.Once
	mtx  sync.RWMutex
}

func NewFailoverConn(ctx context.Context, conn net.Conn, dial dial, onClose func()) *failoverConn {
	var writeBuffers [BufferSize][]byte
	for i := range BufferSize {
		writeBuffers[i] = make([]byte, 0, 1024)
	}
	terminal, finish := context.WithCancelCause(context.Background())
	return &failoverConn{
		terminal: terminal, finish: finish,
		Conn:         conn,
		ctx:          ctx,
		dial:         dial,
		readBuffer:   bytes.NewBuffer(make([]byte, 0, 1024)),
		writeBuffers: writeBuffers,
		onClose:      onClose,
	}
}

// Methods promoted by the embedded Conn would race its replacement.
func (c *failoverConn) current() net.Conn {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	return c.Conn
}

func (c *failoverConn) LocalAddr() net.Addr                { return c.current().LocalAddr() }
func (c *failoverConn) RemoteAddr() net.Addr               { return c.current().RemoteAddr() }
func (c *failoverConn) SetDeadline(t time.Time) error      { return c.current().SetDeadline(t) }
func (c *failoverConn) SetReadDeadline(t time.Time) error  { return c.current().SetReadDeadline(t) }
func (c *failoverConn) SetWriteDeadline(t time.Time) error { return c.current().SetWriteDeadline(t) }

func (c *failoverConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		c.mtx.RLock()
		conn := c.Conn
		n, err := c.read(conn, b)
		if err != nil {
			if err == SessionClosed {
				c.finish(io.EOF)
				conn.Close()
				c.mtx.RUnlock()
				return 0, io.EOF
			}
			c.mtx.RUnlock()
			err = c.awaitConn(conn)
			if err != nil {
				return 0, err
			}
			continue
		}
		c.mtx.RUnlock()
		return n, err
	}
}

func (c *failoverConn) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for len(b) > 0 {
		// Zero is reserved for the terminal frame.
		n := min(len(b), math.MaxUint16)
		if err := c.writeFrame(b[:n]); err != nil {
			return written, err
		}
		written += n
		b = b[n:]
	}
	return written, nil
}

func (c *failoverConn) writeFrame(b []byte) error {
	for {
		if err := context.Cause(c.terminal); err != nil {
			return err
		}
		c.mtx.RLock()
		conn := c.Conn
		_, err := c.write(conn, b)
		if err != nil {
			c.mtx.RUnlock()
			err = c.awaitConn(conn)
			if err != nil {
				return err
			}
			continue
		}
		writeIndex := c.writeIndex % BufferSize
		c.writeBuffers[writeIndex] = append(c.writeBuffers[writeIndex][:0], b...)
		c.writeIndex++
		c.mtx.RUnlock()
		return nil
	}
}

func (c *failoverConn) RestoreConn(conn net.Conn) error {
	_ = c.current().Close()
	c.mtx.Lock()
	defer c.mtx.Unlock()
	// Bound both directions of the replay handshake. Never install a socket
	// that lost the race with cancellation or shutdown.
	ctx, cancel := context.WithTimeout(c.terminal, C.TCPConnectTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	n, err := conn.Write([]byte{
		byte(c.readIndex >> 24),
		byte(c.readIndex >> 16),
		byte(c.readIndex >> 8),
		byte(c.readIndex),
	})
	if err != nil {
		return err
	}
	if n != 4 {
		return io.ErrShortWrite
	}
	var data [4]byte
	_, err = io.ReadFull(conn, data[:])
	if err != nil {
		return err
	}
	writeIndex := binary.BigEndian.Uint32(data[:])
	buffers := make([][]byte, 0, BufferSize)
	for writeIndex != c.writeIndex {
		if len(buffers) == BufferSize {
			return SessionBroken
		}
		buffers = append(buffers, c.writeBuffers[writeIndex%BufferSize])
		writeIndex++
	}
	for _, buffer := range buffers {
		_, err = c.write(conn, buffer)
		if err != nil {
			return err
		}
	}
	if !stop() || ctx.Err() != nil {
		return context.Cause(ctx)
	}
	c.Conn = conn
	if c.await != nil {
		close(c.await)
		c.await = nil
	}
	return nil
}

func (c *failoverConn) Close() error {
	c.once.Do(func() {
		c.finish(io.EOF)
		conn := c.current()
		// Preserve the peer close notification when possible. Never interleave
		// it with a data frame or block shutdown on a stalled peer.
		if c.writeMu.TryLock() {
			closeConn := sync.OnceFunc(func() { _ = conn.Close() })
			timer := time.AfterFunc(250*time.Millisecond, closeConn)
			_, _ = c.write(conn, nil)
			timer.Stop()
			closeConn()
			c.writeMu.Unlock()
		} else {
			_ = conn.Close()
		}
		if c.onClose != nil {
			c.onClose()
		}
	})
	return nil
}

func (c *failoverConn) read(conn net.Conn, b []byte) (int, error) {
	if c.readBuffer.Len() == 0 {
		c.readBuffer.Reset()
		var data [2]byte
		_, err := io.ReadFull(conn, data[:])
		if err != nil {
			return 0, err
		}
		n := binary.BigEndian.Uint16(data[:])
		if n == 0 {
			return 0, SessionClosed
		}
		_, err = io.CopyN(c.readBuffer, conn, int64(n))
		if err != nil {
			c.readBuffer.Reset()
			return 0, err
		}
		// The peer replays whole frames, independent of the caller's read size.
		c.readIndex++
	}
	return c.readBuffer.Read(b)
}

func (c *failoverConn) write(conn net.Conn, b []byte) (int, error) {
	buffer := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(buffer, uint16(len(b)))
	copy(buffer[2:], b)
	n, err := conn.Write(buffer)
	if n != len(buffer) && err == nil {
		err = io.ErrShortWrite
	}
	return max(0, n-2), err
}

func (c *failoverConn) awaitConn(oldConn net.Conn) error {
	c.awaitMtx.Lock()
	defer c.awaitMtx.Unlock()
	if err := context.Cause(c.terminal); err != nil {
		return err
	}
	_ = oldConn.Close()
	c.mtx.Lock()
	if c.Conn != oldConn {
		c.mtx.Unlock()
		return c.ctx.Err()
	}
	var ready chan struct{}
	if c.dial == nil {
		ready = make(chan struct{})
		c.await = ready
	}
	c.mtx.Unlock()
	timer := time.NewTimer(C.TCPConnectTimeout)
	defer timer.Stop()
	if c.dial != nil {
		for {
			select {
			case <-c.terminal.Done():
				return context.Cause(c.terminal)
			case <-c.ctx.Done():
				return c.ctx.Err()
			case <-timer.C:
				c.finish(SessionExpired)
				return context.Cause(c.terminal)
			default:
			}
			conn, err := c.dial()
			if err != nil {
				if err == SessionNotFound {
					c.finish(err)
					return err
				}
				continue
			}
			err = c.RestoreConn(conn)
			if err != nil {
				_ = conn.Close()
				if err == SessionBroken {
					c.finish(err)
					return err
				}
				continue
			}
			return nil
		}
	} else {
		select {
		case <-ready:
		case <-c.terminal.Done():
			return context.Cause(c.terminal)
		case <-timer.C:
			c.finish(SessionExpired)
			return context.Cause(c.terminal)
		case <-c.ctx.Done():
			return c.ctx.Err()
		}
	}
	return nil
}
