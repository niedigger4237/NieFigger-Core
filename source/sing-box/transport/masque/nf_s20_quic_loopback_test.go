package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	quic "github.com/sagernet/quic-go"
)

// A strictly local integration test of the pinned QUIC transport, not a WARP
// or proxy test. Every socket is bound to loopback and the peer certificate is
// generated and trusted only within this test.
func TestNFS20MasqueQUICLoopbackPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore: now.Add(-time.Minute),
		NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, certTemplate, certTemplate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	const alpn = "nf-local-path-test"
	serverTLS := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos: []string{alpn},
		MinVersion: tls.VersionTLS13,
	}
	clientTLS := &tls.Config{
		RootCAs: roots,
		ServerName: "127.0.0.1",
		NextProtos: []string{alpn},
		MinVersion: tls.VersionTLS13,
	}
	openLocal := func() (*quic.Transport, *net.UDPConn) {
		t.Helper()
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		transport := &quic.Transport{Conn: socket}
		t.Cleanup(func() { _ = transport.Close() })
		return transport, socket
	}
	serverTransport, serverSocket := openLocal()
	firstTransport, firstSocket := openLocal()
	nextTransport, nextSocket := openLocal()
	config := func() *quic.Config {
		return &quic.Config{
			EnableDatagrams: true,
			HandshakeIdleTimeout: 4 * time.Second,
			MaxIdleTimeout: 10 * time.Second,
		}
	}
	listener, err := serverTransport.Listen(serverTLS, config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	client, err := firstTransport.Dial(ctx, serverSocket.LocalAddr(), clientTLS, config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.CloseWithError(0, "") })
	server, err := listener.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.CloseWithError(0, "") })
	if got := server.RemoteAddr().String(); got != firstSocket.LocalAddr().String() {
		t.Fatalf("initial peer: %s", got)
	}
	stream, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if err := stream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("before")); err != nil {
		t.Fatal(err)
	}
	peerStream, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := peerStream.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	readString := func(reader io.Reader, expected string) {
		t.Helper()
		got := make([]byte, len(expected))
		if _, err := io.ReadFull(reader, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != expected {
			t.Fatalf("wanted %q got %q", expected, got)
		}
	}
	readString(peerStream, "before")
	path, err := client.AddPath(nextTransport)
	if err != nil {
		t.Fatal(err)
	}
	if err := path.Switch(); !errors.Is(err, quic.ErrPathNotValidated) {
		t.Fatalf("unvalidated path was not rejected: %v", err)
	}
	if err := path.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if err := path.Switch(); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("after")); err != nil {
		t.Fatal(err)
	}
	readString(peerStream, "after")
	if _, err := peerStream.Write([]byte("reply")); err != nil {
		t.Fatal(err)
	}
	readString(stream, "reply")
	if got := server.RemoteAddr().String(); got != nextSocket.LocalAddr().String() {
		t.Fatalf("peer did not adopt validated local address: %s", got)
	}
	if err := client.SendDatagram([]byte("local-datagram")); err != nil {
		t.Fatal(err)
	}
	datagram, err := server.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(datagram) != "local-datagram" {
		t.Fatalf("unexpected datagram: %q", datagram)
	}
}
