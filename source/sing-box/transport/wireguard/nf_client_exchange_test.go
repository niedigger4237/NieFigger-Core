//go:build with_gvisor

package wireguard

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/gvisor/pkg/tcpip"
	"github.com/sagernet/gvisor/pkg/tcpip/adapters/gonet"
	"github.com/sagernet/gvisor/pkg/tcpip/header"
	"github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/conn"
	"github.com/sagernet/wireguard-go/device"
)

// Like the Proton integration fixture, use two independent gVisor stacks
// with fresh keys. Only the local responder's loopback address is dialed.
func clientPair(t *testing.T) (*Endpoint, *stackDevice) {
	t.Helper()
	o, stack, _ := localPairOptions(t)
	return startClient(t, o), stack
}

func localPairOptions(t *testing.T) (EndpointOptions, *stackDevice, *device.Device) {
	t.Helper()
	o := teardownOptions(t)
	key := func() *ecdh.PrivateKey {
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	a, b := key(), key()
	stack, err := newStackDevice(DeviceOptions{Context: t.Context(), Logger: o.Logger, MTU: 1408, Address: []netip.Prefix{netip.PrefixFrom(clientTarget.Addr, 32)}})
	if err != nil {
		t.Fatal(err)
	}
	server := device.NewDevice(t.Context(), stack, conn.NewStdNetBind(nil), device.NewLogger(device.LogLevelSilent, ""), 1, 0, true)
	t.Cleanup(server.Close)
	config := fmt.Sprintf("private_key=%x\npublic_key=%x\nallowed_ip=%s\n", b.Bytes(), a.PublicKey().Bytes(), o.Address[0])
	if err = server.IpcSet(config); err != nil {
		t.Fatal("server IPC failed")
	}
	if err = server.Up(); err != nil {
		t.Fatal(err)
	}
	dump, err := server.IpcGet()
	if err != nil {
		t.Fatal("server IPC read failed")
	}
	var port uint64
	for line := range strings.SplitSeq(dump, "\n") {
		if s, ok := strings.CutPrefix(line, "listen_port="); ok {
			port, err = strconv.ParseUint(s, 10, 16)
			break
		}
	}
	if err != nil || port == 0 {
		t.Fatal("no server port")
	}
	o.Dialer = &nativeListener{}
	o.PrivateKey = base64.StdEncoding.EncodeToString(a.Bytes())
	o.Peers[0].Endpoint = M.ParseSocksaddrHostPort("127.0.0.1", uint16(port))
	o.Peers[0].PublicKey = base64.StdEncoding.EncodeToString(b.PublicKey().Bytes())
	return o, stack, server
}

func TestNFS46EncryptedRebuild(t *testing.T) {
	e, server := clientPair(t)
	addr := tcpip.FullAddress{NIC: tun.DefaultNIC, Addr: tun.AddressFromAddr(clientTarget.Addr), Port: clientTarget.Port}
	udp, err := gonet.DialUDP(server.stack, &addr, nil, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for i := range 3 {
		if i > 0 {
			time.Sleep(50 * time.Millisecond)
		} // allow the local peer's initiation rate limit
		c, err := e.DialContext(t.Context(), "udp", clientTarget)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(8 * time.Second)
		_ = udp.SetDeadline(deadline)
		_ = c.SetDeadline(deadline)
		if _, err = c.Write([]byte{byte(i + 1)}); err != nil {
			t.Fatal(err)
		}
		var p [8]byte
		n, src, err := udp.ReadFrom(p[:])
		if err != nil || n != 1 || p[0] != byte(i+1) {
			t.Fatal("request", i, n, err)
		}
		if _, err = udp.WriteTo(p[:n], src); err != nil {
			t.Fatal(err)
		}
		n, err = c.Read(p[:])
		if err != nil || n != 1 || p[0] != byte(i+1) {
			t.Fatal("response", i, n, err)
		}
		_ = c.Close()
		if i == 0 {
			advanceIdle(t, e)
		} // resume
		if i == 1 {
			advanceIdle(t, e)
			advanceIdle(t, e)
		} // rebuild
	}
	listener, err := gonet.ListenTCP(server.stack, addr, header.IPv4ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	result := make(chan error, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			result <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(8 * time.Second))
		_, err = io.Copy(io.Discard, c)
		if err == nil {
			_, err = c.Write([]byte("ack"))
		}
		result <- err
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	c, err := e.DialContext(ctx, "tcp", clientTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if err = c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if e.ClientUsage().TCP != 1 {
		t.Fatal("half-close dropped TCP owner")
	}
	if _, ok := idleToken(e); ok {
		t.Fatal("timer armed with active TCP")
	}
	var ack [3]byte
	if _, err = io.ReadFull(c, ack[:]); err != nil || string(ack[:]) != "ack" {
		t.Fatal("no response after FIN", err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if e.ClientUsage().TCP != 0 {
		t.Fatal("TCP owner retained")
	}
}
