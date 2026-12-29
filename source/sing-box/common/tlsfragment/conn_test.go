package tf_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"os"
	"testing"

	tf "github.com/sagernet/sing-box/common/tlsfragment"

	"github.com/stretchr/testify/require"
)

func TestTLSFragment(t *testing.T) {
	t.Parallel()
	tcpConn, config := fragmentPeer(t)
	tlsConn := tls.Client(tf.NewConn(tcpConn, context.Background(), true, false, 0), config)
	require.NoError(t, tlsConn.Handshake())
}

func TestTLSRecordFragment(t *testing.T) {
	t.Parallel()
	tcpConn, config := fragmentPeer(t)
	tlsConn := tls.Client(tf.NewConn(tcpConn, context.Background(), false, true, 0), config)
	require.NoError(t, tlsConn.Handshake())
}

func TestTLS2Fragment(t *testing.T) {
	t.Parallel()
	tcpConn, config := fragmentPeer(t)
	tlsConn := tls.Client(tf.NewConn(tcpConn, context.Background(), true, true, 0), config)
	require.NoError(t, tlsConn.Handshake())
}

// The upstream integration target remains the default. The isolated CI
// terminates TLS on loopback and trusts only the fixture certificate.
func fragmentPeer(t *testing.T) (net.Conn, *tls.Config) {
	t.Helper()
	address := "1.1.1.1:443"
	config := &tls.Config{ServerName: "www.cloudflare.com"}
	if os.Getenv("NF_TEST_LOOPBACK_TLS") == "1" {
		server := httptest.NewTLSServer(nil)
		t.Cleanup(server.Close)
		address = server.Listener.Addr().String()
		config.ServerName = "example.com"
		config.RootCAs = x509.NewCertPool()
		config.RootCAs.AddCert(server.Certificate())
	}
	c, err := net.Dial("tcp", address)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c, config
}
