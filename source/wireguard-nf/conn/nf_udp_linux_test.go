// SPDX-License-Identifier: MIT

package conn

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

type nfWriter func([]ipv6.Message) (int, error)

func (f nfWriter) WriteBatch(m []ipv6.Message, _ int) (int, error) { return f(m) }

type nfReader func([]ipv6.Message) (int, error)

func (f nfReader) ReadBatch(m []ipv6.Message, _ int) (int, error) { return f(m) }

func TestNFS48PartialFallback(t *testing.T) {
	for _, stale := range []bool{false, true} {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s := NewStdNetBind(nil).(*StdNetBind)
		s.ipv4, s.ipv4TxOffload = c, true
		ep := &StdNetEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:1234")}
		packets := [][]byte{[]byte("_abcd"), []byte("_efgh"), []byte("_1234567"), []byte("_7654321"), []byte("_abc")}
		calls := 0
		writer := nfWriter(func(m []ipv6.Message) (int, error) {
			calls++
			switch calls {
			case 1:
				if len(m) != 2 || len(m[0].Buffers) != 2 || len(m[1].Buffers) != 3 {
					t.Fatal(m)
				}
				if stale {
					s.ipv4 = nil // Close or a network change raced the failed write
					return 1, os.NewSyscallError("sendmmsg", unix.EINVAL)
				}
				return 1, nil
			case 2:
				if !stale {
					if len(m) != 1 || len(m[0].Buffers) != 3 {
						t.Fatal(m)
					}
					return -1, os.NewSyscallError("sendmmsg", unix.EIO)
				}
			}
			if len(m) != 3 {
				t.Fatalf("retried %d datagrams", len(m))
			}
			for i := range m {
				if len(m[i].Buffers) != 1 || !bytes.Equal(m[i].Buffers[0], packets[2+i][1:]) || len(m[i].OOB) != 0 {
					t.Fatal("stale iovec/control", m[i])
				}
			}
			if stale {
				return 0, net.ErrClosed
			}
			return len(m), nil
		})
		err = s.sendDatagrams(c, writer, net.UDPAddrFromAddrPort(ep.AddrPort), ep, packets, 1, true, false)
		var disabled ErrUDPGSODisabled
		if !errors.As(err, &disabled) || s.ipv4TxOffload != stale || (!stale && (calls != 3 || disabled.RetryErr != nil)) || (stale && (calls != 2 || !errors.Is(err, net.ErrClosed))) {
			t.Fatal(err, calls)
		}
	}
}

func TestNFS48ErrorsAndReuse(t *testing.T) {
	s := NewStdNetBind(nil).(*StdNetBind)
	m := s.getMessages()
	head := &(*m)[0]
	head.Buffers = net.Buffers{{1}, {2}, {3}}
	head.OOB = head.OOB[:1]
	head.Addr = &net.UDPAddr{}
	head.Flags = unix.MSG_TRUNC
	backing := head.Buffers
	resetMessages((*m)[:1])
	if head.Addr != nil || head.Flags != 0 || len(head.OOB) != 0 || len(head.Buffers) != 1 {
		t.Fatal(head)
	}
	for _, p := range backing {
		if p != nil {
			t.Fatal("retained payload")
		}
	}
	for _, n := range []int{-1, 0, 2} {
		if _, err := s.send(nil, nfWriter(func([]ipv6.Message) (int, error) { return n, nil }), (*m)[:1]); err == nil {
			t.Fatal(n)
		}
	}
	for _, flags := range []int{unix.MSG_TRUNC, unix.MSG_CTRUNC, 0} {
		for _, gro := range []bool{true, false} {
			bufs := [][]byte{{0}, {0}}
			sizes := []int{-1, -1}
			eps := make([]Endpoint, 2)
			reader := nfReader(func(m []ipv6.Message) (int, error) {
				m[0].Flags = flags
				if flags != 0 {
					m[0].N = 1
				}
				return 1, nil
			})
			n, err := s.receiveIP(reader, nil, gro, bufs, sizes, eps)
			if err != nil || (gro && n != 0) || (!gro && (n != 1 || sizes[0] != 0)) {
				t.Fatal(n, err, sizes)
			}
		}
	}
	for _, e := range []error{nil, net.ErrClosed} {
		r := nfReader(func([]ipv6.Message) (int, error) { return 0, e })
		_, err := s.receiveIP(r, nil, true, [][]byte{{0}}, make([]int, 1), make([]Endpoint, 1))
		if err == nil || (e != nil && !errors.Is(err, e)) {
			t.Fatal(err)
		}
	}
}

func TestNFS48SplitGRO(t *testing.T) {
	s := NewStdNetBind(nil).(*StdNetBind)
	bufs := make([][]byte, 128)
	for i := range bufs {
		bufs[i] = make([]byte, 256)
	}
	sizes, eps := make([]int, 128), make([]Endpoint, 128)
	r := nfReader(func(m []ipv6.Message) (int, error) {
		if len(m) != 2 {
			t.Fatal(len(m))
		}
		for i := range m {
			msg := &m[i]
			msg.Addr = &net.UDPAddr{IP: net.IPv6loopback, Port: 1000 + i}
			msg.N = 191
			for j := range msg.N {
				msg.Buffers[0][j] = byte(64*i + j/3)
			}
			msg.OOB = msg.OOB[:0]
			setGSOSize(&msg.OOB, 3)
			(*unix.Cmsghdr)(unsafe.Pointer(&msg.OOB[0])).Type = unix.UDP_GRO
			msg.NN = len(msg.OOB)
		}
		return 2, nil
	})
	n, err := s.receiveIP(r, nil, true, bufs, sizes, eps)
	if err != nil || n != 128 {
		t.Fatal(n, err)
	}
	for i := range n {
		want := 3
		if i%64 == 63 {
			want = 2
		}
		if sizes[i] != want || !bytes.Equal(bufs[i][:want], bytes.Repeat([]byte{byte(i)}, want)) || eps[i].(*StdNetEndpoint).Port() != uint16(1000+i/64) {
			t.Fatal(i, sizes[i], eps[i])
		}
	}
	bufs[0] = make([]byte, 2)
	if _, err = s.receiveIP(r, nil, true, bufs, sizes, eps); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
}

func TestNFS48Loopback(t *testing.T) {
	s := NewStdNetBind(nil).(*StdNetBind)
	defer s.Close()
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 65535)
	}
	sizes, eps := make([]int, len(bufs)), make([]Endpoint, len(bufs))
	for _, plain := range []bool{false, true} {
		fns, port, err := s.Open(0)
		if err != nil {
			t.Fatal(err)
		}
		if plain {
			s.ipv4TxOffload, s.ipv6TxOffload = false, false
		}
		for i, c := range []*net.UDPConn{s.ipv4, s.ipv6} {
			if c == nil {
				t.Fatalf("missing IP family %d", i)
			}
			ip := []string{"127.0.0.1", "::1"}[i]
			ep := &StdNetEndpoint{AddrPort: netip.AddrPortFrom(netip.MustParseAddr(ip), port)}
			packets := [][]byte{}
			for j, size := range []int{1, 1280, 1400, 1420, 1500, 1500, 1200} {
				packets = append(packets, bytes.Repeat([]byte{byte(j + 1)}, size+1))
			}
			if err = c.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err = s.Send(packets, ep, 1); err != nil {
				var disabled ErrUDPGSODisabled
				if !errors.As(err, &disabled) || disabled.RetryErr != nil {
					t.Fatal(err)
				}
			}
			for j := 0; j < len(packets); {
				n, err := fns[i](bufs, sizes, eps)
				if err != nil || n == 0 {
					t.Fatal(n, err)
				}
				for k := range n {
					if j >= len(packets) || !bytes.Equal(bufs[k][:sizes[k]], packets[j][1:]) || eps[k].DstIP() != ep.DstIP() {
						t.Fatal(ip, j, sizes[k])
					}
					j++
				}
			}
		}
		done := make(chan error, 1)
		go func() { _, err := fns[0](bufs, sizes, eps); done <- err }()
		if err = s.Close(); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	}
}
