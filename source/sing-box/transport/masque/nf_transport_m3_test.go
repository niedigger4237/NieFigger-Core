package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/quic-go/quicvarint"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

type nfLoopDialer struct{}
func (nfLoopDialer) DialContext(ctx context.Context, network string, dest M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, dest.String())
}
func (nfLoopDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
}

func nfTLS(t *testing.T) (boxTLS.Config, tls.Certificate) {
	t.Helper()
	client, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	server, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil { t.Fatal(err) }
	clientCert, err := GenerateCert(client, &client.PublicKey)
	if err != nil { t.Fatal(err) }
	serverCert, err := GenerateCert(server, &server.PublicKey)
	if err != nil { t.Fatal(err) }
	config, err := boxTLS.NewMASQUEClient(t.Context(), nil, "localhost", clientCert, client, &server.PublicKey, option.MASQUEOutboundTLSOptions{})
	if err != nil { t.Fatal(err) }
	std, err := config.STDConfig()
	if err != nil { t.Fatal(err) }
	if std.VerifyPeerCertificate(nil,nil) == nil { t.Fatal("empty peer certificate accepted") }
	if err := std.VerifyPeerCertificate(serverCert,nil); err != nil { t.Fatal(err) }
	if std.VerifyPeerCertificate(clientCert,nil) == nil { t.Fatal("wrong peer key accepted") }
	return config,tls.Certificate{Certificate:serverCert,PrivateKey:server}
}

func nfPacket(v6 bool) []byte {
	if v6 {
		b:=make([]byte,48)
		b[0]=0x60; b[6]=17; b[7]=64
		binary.BigEndian.PutUint16(b[4:6],8)
		copy(b[8:24],net.ParseIP("2001:db8::2").To16())
		copy(b[24:40],net.ParseIP("2001:db8::3").To16())
		binary.BigEndian.PutUint16(b[44:46],8)
		return b
	}
	b:=make([]byte,28)
	b[0]=0x45;b[8]=64;b[9]=17
	binary.BigEndian.PutUint16(b[2:4],uint16(len(b)))
	copy(b[12:16],[]byte{192,0,2,2})
	copy(b[16:20],[]byte{192,0,2,3})
	binary.BigEndian.PutUint16(b[24:26],8)
	binary.BigEndian.PutUint16(b[10:12],ipv4HeaderChecksum(b[:20]))
	return b
}

func nfCapsule(typ uint64,b []byte) []byte {
	frame:=quicvarint.Append(nil,typ)
	frame=quicvarint.Append(frame,uint64(len(b)))
	return append(frame,b...)
}

func TestNFMasqueH2CapsuleBounds(t *testing.T) {
	p:=nfPacket(false)
	frame:=append(nfCapsule(99,[]byte("ignore")),nfCapsule(0,p)...)
	stream:=h2DatagramStream{responseBody:io.NopCloser(bytes.NewReader(frame))}
	got,err:=stream.ReceiveDatagram(t.Context())
	if err!=nil||!bytes.Equal(got,p){t.Fatal("capsule roundtrip failed",err)}
	oversized:=quicvarint.Append(quicvarint.Append(nil,0),1<<32)
	stream2:=h2DatagramStream{responseBody:io.NopCloser(bytes.NewReader(oversized))}
	if _,err:=stream2.ReceiveDatagram(t.Context());err==nil{t.Fatal("oversized capsule accepted")}
	for _,b:=range [][]byte{nil,{0x45},p[:20],append(append([]byte(nil),p...),0)}{
		if validateIPPacket(b)==nil{t.Fatal("invalid packet accepted")}
	}
	c:=h2IpConn{}
	for _,v6:=range []bool{false,true}{
		p:=nfPacket(v6); before:=bytes.Clone(p)
		got,err:=c.composeDatagram(p)
		if err!=nil||!bytes.Equal(p,before){t.Fatal("packet mutated or rejected",err)}
		pos:=8;if v6{pos=7}
		if got[pos]!=63{t.Fatal("TTL/hop limit not decremented")}
	}
}

func TestNFMasqueH2LocalConnectIP(t *testing.T) {
	conf,cert:=nfTLS(t)
	peerWaiting := make(chan struct{}, 1)
	peerResult := make(chan error, 1)
	server:=httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		if r.Method!=http.MethodConnect||r.Header.Get("cf-connect-proto")!="cf-connect-ip"||r.Header.Get("Capsule-Protocol")!="?1"||r.Header.Get("pq-enabled")!="false"||r.ProtoMajor!=2||len(r.TLS.PeerCertificates)!=1{
			w.WriteHeader(http.StatusBadRequest);return
		}
		w.WriteHeader(http.StatusOK);w.(http.Flusher).Flush()
		reader:=h2DatagramStream{responseBody:r.Body}
		var peerErr error
		defer func() { select { case peerResult <- peerErr: default: } }()
		for i:=0;i<2;i++ {
			p,err:=reader.ReceiveDatagram(r.Context());if err!=nil{return}
			if _,err=w.Write(nfCapsule(0,p));err!=nil{return};w.(http.Flusher).Flush()
		}
		select { case peerWaiting <- struct{}{}: default: }
		_, peerErr = reader.ReceiveDatagram(r.Context())
	}))
	server.EnableHTTP2=true
	server.TLS=&tls.Config{Certificates:[]tls.Certificate{cert},ClientAuth:tls.RequireAnyClientCert}
	server.StartTLS();defer server.Close()
	ctx,cancel:=context.WithTimeout(t.Context(),5*time.Second);defer cancel()
	closer,conn,rsp,err:=ConnectTunnel(ctx,nfLoopDialer{},conf,nil,"https://localhost",server.Listener.Addr(),true,nil)
	if conn != nil { defer conn.Close() }
	if closer != nil { defer closer.Close() }
	if err != nil || rsp == nil || rsp.StatusCode != http.StatusOK || closer == nil || conn == nil {
		t.Fatalf("H2 connect failed: response=%v error=%v", rsp, err)
	}
	cancel() // successful CONNECT must outlive its handshake context
	timer:=time.AfterFunc(5*time.Second,func(){_ = closer.Close()});defer timer.Stop()
	for _,v6:=range []bool{false,true}{
		p:=nfPacket(v6)
		if _,err:=conn.WritePacket(p);err!=nil{t.Fatal(err)}
		got,err:=conn.ReadPacket();if err!=nil{t.Fatal(err)}
		pos:=8;if v6{pos=7}
		if len(got)!=len(p)||got[pos]!=63{t.Fatal("H2 packet mismatch")}
	}
	if conf.NextProtos()[0]!="h3"{t.Fatal("shared ALPN changed")}
	if !timer.Stop() { t.Fatal("H2 fixture watchdog fired before explicit close") }
	t.Run("S21C_close_pending_IO", func(t *testing.T) {
		nfS21AssertSessionClose(t, closer, conn, peerWaiting, peerResult)
	})
}

// Reject the listener API to prove the H3 path uses a destination-aware UDP dial.
type nfConnectedUDPDialer struct{ nfLoopDialer }
func (nfConnectedUDPDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("unexpected unconnected UDP listener")
}

func TestNFMasqueH3LocalConnectIP(t *testing.T) {
	conf,cert:=nfTLS(t)
	udp,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err!=nil{t.Fatal(err)}
	defer udp.Close()
	const rounds = 12
	var requests, echoed atomic.Int32
	peerWaiting := make(chan struct{}, 1)
	peerResult := make(chan error, 1)
	server:=http3.Server{TLSConfig:&tls.Config{Certificates:[]tls.Certificate{cert},ClientAuth:tls.RequireAnyClientCert},EnableDatagrams:true,
		Handler:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			requests.Add(1)
			if r.Method!=http.MethodConnect||r.Proto!="cf-connect-ip"||r.TLS==nil||len(r.TLS.PeerCertificates)!=1{w.WriteHeader(400);return}
			proxy:=connectip.Proxy{}
			conn,err:=proxy.Proxy(w,&connectip.Request{});if err!=nil{return}
			var peerErr error
			defer func() { select { case peerResult <- peerErr: default: } }()
			defer conn.Close()
			b:=make([]byte,65535)
			for i:=0;i<2*rounds;i++ {
				n,err:=conn.ReadPacket(b,true);if err!=nil{return}
				echoed.Add(1)
				if _,err=conn.WritePacket(b[:n]);err!=nil{return}
			}
			select { case peerWaiting <- struct{}{}: default: }
			_, peerErr = conn.ReadPacket(b, true)
		})}
	defer server.Close()
	go func(){_ = server.Serve(udp)}()
	ctx,cancel:=context.WithTimeout(t.Context(),8*time.Second);defer cancel()
	var local net.Addr
	var stages, diagnostics []string
	closer,conn,rsp,err:=connectTunnel(ctx,nfConnectedUDPDialer{},conf,tunnelQUICConfig(0,0),"https://localhost",udp.LocalAddr(),false,nil,func(addr net.Addr){local=addr},h3ExchangeOptions{stage:func(s string){stages=append(stages,s)},diagnostic:func(s string){diagnostics=append(diagnostics,s)}})
	if conn != nil {
		defer conn.Close()
	}
	if closer != nil {
		defer closer.Close()
	}
	if got:=strings.Join(diagnostics,"|"); !strings.Contains(got,"phase=settings_ready") || !strings.Contains(got,"settings_created=1") || !strings.Contains(got,"phase=connect_ready") || !strings.Contains(got,"udp_observed=true") {t.Fatalf("missing setup trace: %s",got)}
	if got:=strings.Join(stages,"|");got!="QUIC ready|waiting HTTP/3 SETTINGS|HTTP/3 SETTINGS ready|CONNECT-IP request/response|CONNECT-IP HTTP 200; advertising routes|CONNECT-IP routes ready"{t.Fatalf("H3 stages: %s",got)}
	if a,ok:=local.(*net.UDPAddr); !ok || a.Port==0 { t.Fatalf("missing actual H3 UDP local endpoint: %v",local) }
	if err != nil || rsp == nil || rsp.StatusCode != http.StatusOK || closer == nil || conn == nil {
		t.Fatalf("H3 connect failed: response=%v error=%v", rsp, err)
	}
	timer := time.AfterFunc(8*time.Second, func() { _ = closer.Close() })
	defer timer.Stop()

	// S21B: distinguish an ongoing packet exchange from repeated CONNECT setup.
	// This is a single local path, not a migration or public VPN test.
	exchange := func(t *testing.T, first, last int) {
		t.Helper()
		for round := first; round < last; round++ {
			for family, v6 := range []bool{false, true} {
				p := nfPacket(v6)
				pos, addrStart, udpStart := 8, 12, 20
				if v6 {
					pos, addrStart, udpStart = 7, 8, 40
				}
				// Unique UDP source port for every synthetic packet. The IP
				// header checksum is unaffected by this transport field.
				binary.BigEndian.PutUint16(p[udpStart:udpStart+2], uint16(1024+round*2+family))
				if _, err := conn.WritePacket(p); err != nil {
					t.Fatalf("round %d IPv6=%t: write: %v", round, v6, err)
				}
				got, err := conn.ReadPacket()
				if err != nil {
					t.Fatalf("round %d IPv6=%t: read: %v", round, v6, err)
				}
				if len(got) != len(p) || got[pos] != 62 || !bytes.Equal(got[addrStart:], p[addrStart:]) {
					t.Fatalf("round %d IPv6=%t: H3 packet identity mismatch", round, v6)
				}
				if n := requests.Load(); n != 1 {
					t.Fatalf("round %d: expected one CONNECT, got %d", round, n)
				}
			}
		}
	}

	if !t.Run("S21B_before_setup_cancel", func(t *testing.T) {
		exchange(t, 0, 1)
	}) {
		return
	}
	cancel()
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("setup context was not cancelled: %v", ctx.Err())
	}
	if !t.Run("S21B_after_setup_cancel", func(t *testing.T) {
		exchange(t, 1, rounds)
	}) {
		return
	}
	if n := echoed.Load(); n != 2*rounds {
		t.Fatalf("server echoed %d packets, want %d", n, 2*rounds)
	}
	if n := requests.Load(); n != 1 {
		t.Fatalf("server received %d CONNECT requests, want one", n)
	}
	t.Logf("S21B local H3 continuity: %d IPv4/IPv6 packet round trips, one CONNECT, setup cancelled", 2*rounds)
	if !timer.Stop() { t.Fatal("H3 fixture watchdog fired before explicit close") }
	t.Run("S21C_close_pending_IO", func(t *testing.T) {
		nfS21AssertSessionClose(t, closer, conn, peerWaiting, peerResult)
	})
}

// nfS21AssertSessionClose checks the production session close contract against
// two live, idle CONNECT-IP peers. No packet is forwarded outside the fixture.
func nfS21AssertSessionClose(t *testing.T, closer io.Closer, conn IpConn, peerWaiting <-chan struct{}, peerResult <-chan error) {
	t.Helper()
	deadline, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	select {
	case <-peerWaiting:
	case <-deadline.Done():
		t.Fatal("peer did not reach its final read")
	}

	started := make(chan struct{})
	readResult := make(chan error, 1)
	go func() {
		close(started)
		_, err := conn.ReadPacket()
		readResult <- err
	}()
	select {
	case <-started:
	case <-deadline.Done():
		t.Fatal("client read did not start")
	}

	// Neither peer sends another packet. A read ending before close indicates
	// that the otherwise live fixture was already broken.
	pending := time.NewTimer(25 * time.Millisecond)
	defer pending.Stop()
	select {
	case err := <-readResult:
		t.Fatalf("client read returned before close: %v", err)
	case err := <-peerResult:
		t.Fatalf("peer read returned before close: %v", err)
	case <-pending.C:
	case <-deadline.Done():
		t.Fatal("timed out before close")
	}

	const callers = 4
	session := &tunnelSession{conn: conn, closer: closer}
	startClose := make(chan struct{})
	closeResults := make(chan error, callers)
	for i := 0; i < callers; i++ {
		go func() {
			<-startClose
			closeResults <- session.close()
		}()
	}
	close(startClose)
	var first error
	for i := 0; i < callers; i++ {
		select {
		case err := <-closeResults:
			if i == 0 {
				first = err
			} else if (err == nil) != (first == nil) || (first != nil && err.Error() != first.Error()) {
				t.Fatalf("concurrent close results differ: first=%v current=%v", first, err)
			}
		case <-deadline.Done():
			t.Fatalf("only %d/%d close calls completed", i, callers)
		}
	}

	select {
	case err := <-readResult:
		if err == nil {
			t.Fatal("client unexpectedly read a packet after close")
		}
	case <-deadline.Done():
		t.Fatal("client read was not interrupted")
	}
	select {
	case err := <-peerResult:
		if err == nil {
			t.Fatal("peer unexpectedly read a packet after close")
		}
	case <-deadline.Done():
		t.Fatal("peer did not finish its blocked read and handler cleanup")
	}
	t.Logf("S21C: %d close callers completed; client and peer reads terminated; close result=%v", callers, first)
}

func TestNFMasqueTransportMismatch(t *testing.T) {
	conf,_:=nfTLS(t)
	for _,h2:=range []bool{false,true}{
		var addr net.Addr=&net.TCPAddr{}
		if h2{addr=&net.UDPAddr{}}
		if _,_,_,err:=ConnectTunnel(t.Context(),nfLoopDialer{},conf,nil,"https://localhost",addr,h2,nil);err==nil{t.Fatal("wrong transport endpoint accepted")}
	}
	_,err:=boxTLS.NewMASQUEClient(t.Context(),nil,"localhost",nil,nil,nil,option.MASQUEOutboundTLSOptions{})
	if err==nil{t.Fatal("missing peer pin accepted")}
}

// Keep the imports used by the peer verification and cancellation contracts.
var _ = x509.ErrUnsupportedAlgorithm
var _ = errors.Is

type nfH2PipeDialer struct { nfLoopDialer; conn net.Conn }

func (d nfH2PipeDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}

// A peer may finish TLS but never consume the HTTP/2 preface. A net.Pipe
// has no send buffer, so the preface write must be interrupted on cancellation.
func TestNFMasqueH2CancelBlockedPreface(t *testing.T) {
	conf, cert := nfTLS(t)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	ready := make(chan error, 1)
	go func() {
		peer := tls.Server(server, &tls.Config{
			Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert,
			NextProtos: []string{"h2"}, SessionTicketsDisabled: true,
		})
		ready <- peer.HandshakeContext(ctx)
	}()
	result := make(chan error, 1)
	go func() {
		c, ip, _, err := ConnectTunnelH2(ctx, nfH2PipeDialer{conn: client}, conf,
			&net.TCPAddr{IP: net.IPv4(127,0,0,1), Port:443}, "https://localhost")
		if c != nil { _ = c.Close() }
		if ip != nil { _ = ip.Close() }
		result <- err
	}()
	select {
	case err := <-ready:
		if err != nil { t.Fatal(err) }
	case <-ctx.Done():
		t.Fatal("TLS handshake did not complete")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "H2") {
			t.Fatalf("expected staged cancellation, got %v", err)
		}
	case <-time.After(2*time.Second):
		t.Fatal("H2 setup failed to stop on cancellation")
	}
}

func TestNFMasqueH3ExchangeTimeout(t *testing.T) {
	if h3ExchangeTimeout(0)!=5*time.Second || h3ExchangeTimeout(7*time.Second)!=7*time.Second { t.Fatal("exchange budget policy") }
	conf,cert:=nfTLS(t)
	udp,err:=net.ListenUDP("udp4",&net.UDPAddr{IP:net.IPv4(127,0,0,1)})
	if err!=nil{t.Fatal(err)}
	defer udp.Close()
	requestSeen:=make(chan struct{},1)
	server:=http3.Server{TLSConfig:&tls.Config{Certificates:[]tls.Certificate{cert},ClientAuth:tls.RequireAnyClientCert},EnableDatagrams:true,
		Handler:http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			select{case requestSeen<-struct{}{}:default:}
			<-r.Context().Done()
		})}
	defer server.Close()
	go func(){_ = server.Serve(udp)}()
	ctx,cancel:=context.WithTimeout(t.Context(),8*time.Second);defer cancel()
	var stages []string
	closer,ip,rsp,err:=connectTunnel(ctx,nfConnectedUDPDialer{},conf,DefaultQuicConfig(0,0),"https://localhost",udp.LocalAddr(),false,nil,nil,
		h3ExchangeOptions{timeout:500*time.Millisecond,stage:func(s string){stages=append(stages,s)}})
	if closer!=nil{_ = closer.Close()}
	if ip!=nil{_ = ip.Close()}
	if !errors.Is(err,context.DeadlineExceeded)||rsp!=nil||ctx.Err()!=nil{t.Fatalf("expected independent exchange timeout, got %v response=%v parent=%v",err,rsp,ctx.Err())}
	if !strings.Contains(strings.Join(stages,"|"),"CONNECT-IP request/response"){t.Fatalf("wrong failure phase: %v",stages)}
	select{case <-requestSeen:default:t.Fatal("server did not receive request")}
}

func TestNFMasqueTunnelQUICConfig(t *testing.T) {
	cfg := tunnelQUICConfig(30*time.Second, 0)
	if cfg.InitialPacketSize != 1331 || cfg.DisablePathMTUDiscovery || !cfg.EnableDatagrams || cfg.KeepAlivePeriod != 30*time.Second {
		t.Fatalf("unexpected CONNECT-IP default: %+v", cfg)
	}
	explicit := tunnelQUICConfig(time.Second, 1200)
	if explicit.InitialPacketSize != 1200 || !explicit.DisablePathMTUDiscovery || explicit.KeepAlivePeriod != time.Second {
		t.Fatalf("explicit initial packet size lost: %+v", explicit)
	}
	legacy := DefaultQuicConfig(time.Second, 0)
	if legacy.InitialPacketSize != 0 || legacy.DisablePathMTUDiscovery {
		t.Fatalf("legacy QUIC default changed: %+v", legacy)
	}
}

func TestNFMasqueH3WrongPeerRejectedBeforeConnect(t *testing.T) {
	conf, _ := nfTLS(t)
	_, wrongCert := nfTLS(t)
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127,0,0,1)})
	if err != nil { t.Fatal(err) }
	defer udp.Close()
	requestSeen := make(chan struct{}, 1)
	server := http3.Server{TLSConfig: &tls.Config{Certificates: []tls.Certificate{wrongCert}, ClientAuth: tls.RequireAnyClientCert}, EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select { case requestSeen <- struct{}{}: default: }
			w.WriteHeader(http.StatusForbidden)
		})}
	defer server.Close()
	go func(){ _ = server.Serve(udp) }()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var stages []string
	closer, ip, rsp, err := connectTunnel(ctx, nfConnectedUDPDialer{}, conf, tunnelQUICConfig(0,0), "https://localhost", udp.LocalAddr(), false, nil, nil,
		h3ExchangeOptions{stage: func(s string){ stages=append(stages,s) }})
	if closer != nil { _ = closer.Close() }
	if ip != nil { _ = ip.Close() }
	if err == nil || rsp != nil || len(stages)!=0 || ctx.Err()!=nil {
		t.Fatalf("wrong peer must fail TLS before HTTP/3: err=%v response=%v stages=%v parent=%v", err,rsp,stages,ctx.Err())
	}
	select { case <-requestSeen: t.Fatal("CONNECT reached untrusted peer"); default: }
}
