// SPDX-License-Identifier: MIT

package conn

import (
	"net"
	"testing"

	"golang.org/x/net/ipv6"
)

// Simulate one non-aggregated datagram returned on a GRO-enabled socket.
type singleRead struct{ addr *net.UDPAddr }

func (r *singleRead) ReadBatch(msgs []ipv6.Message, _ int) (int, error) {
	msgs[0].Addr = r.addr
	msgs[0].N = 1400
	return 1, nil
}

func BenchmarkNFS48GROSingle(b *testing.B) {
	bind := NewStdNetBind(nil).(*StdNetBind)
	r := &singleRead{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}}
	bufs := make([][]byte, IdealBatchSize)
	for i := range bufs {
		bufs[i] = make([]byte, 1500)
	}
	sizes, eps := make([]int, len(bufs)), make([]Endpoint, len(bufs))
	b.ReportAllocs()
	for b.Loop() {
		n, err := bind.receiveIP(r, nil, true, bufs, sizes, eps)
		if err != nil || n != 1 || sizes[0] != 1400 {
			b.Fatal(n, err)
		}
	}
}

func BenchmarkNFS48SingleSend(b *testing.B) {
	target, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer target.Close()
	bind := NewStdNetBind(nil).(*StdNetBind)
	if _, _, err = bind.Open(0); err != nil {
		b.Fatal(err)
	}
	defer bind.Close()
	ep, err := bind.ParseEndpoint(target.LocalAddr().String())
	if err != nil {
		b.Fatal(err)
	}
	packets := [][]byte{make([]byte, 1400)}
	b.ReportAllocs()
	for b.Loop() {
		if err := bind.Send(packets, ep, 0); err != nil {
			b.Fatal(err)
		}
	}
}
