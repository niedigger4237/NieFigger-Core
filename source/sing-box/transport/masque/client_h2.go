package masque

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/sagernet/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/net/http2"
)

const h2DatagramCapsuleType uint64 = 0
const maxH2CapsulePayload = 65535 + 40

const (
	ipv4HeaderLen = 20
	ipv6HeaderLen = 40
)

func ConnectTunnelH2(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, endpoint *net.TCPAddr, connectUri string) (io.Closer, IpConn, *http.Response, error) {
	return connectTunnelH2(ctx, dialer, tlsConfig, endpoint, connectUri, nil)
}

func connectTunnelH2(ctx context.Context, dialer N.Dialer, tlsConfig aTLS.Config, endpoint *net.TCPAddr, connectUri string, measure *setupMeasurement) (io.Closer, IpConn, *http.Response, error) {
	if endpoint == nil {
		return nil, nil, nil, errors.New("missing HTTP/2 TCP endpoint")
	}

	template, err := uritemplate.New(connectUri)
	if err != nil {
		return nil, nil, nil, err
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.SetNextProtos([]string{"h2"})

	measure.mark("tcp")
	// Match the QUIC path. net.ParseIP may encode IPv4 as IPv4-mapped
	// IPv6. A WireGuard stack dialer chooses the local family before connect.
	destination := M.SocksaddrFromNetIP(endpoint.AddrPort()).Unwrap()
	conn, err := dialer.DialContext(ctx, N.NetworkTCP, destination)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("MASQUE H2 TCP dial: %w", err)
	}
	measure.mark("tls")
	// Bound all setup I/O, including HTTP/2 client preface/SETTINGS writes.
	// Detach the callback only after CONNECT succeeds; the session then owns conn.
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	tlsConn, err := tlsConfig.Client(conn)
	if err != nil {
		_ = conn.Close()
		return nil, nil, nil, fmt.Errorf("MASQUE H2 TLS setup: %w", err)
	}
	if err = tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, nil, fmt.Errorf("MASQUE H2 TLS handshake: %w", err)
	}

	if tlsConn.ConnectionState().NegotiatedProtocol != "h2" {
		_ = tlsConn.Close()
		return nil, nil, nil, errors.New("MASQUE HTTP/2 ALPN not negotiated")
	}
	measure.mark("http_init")
	pool := new(h2SingleConn)
	tr := &http2.Transport{ConnPool: pool}
	health := &h2HealthConn{Conn: tlsConn}
	cc, err := tr.NewClientConn(health)
	if err != nil {
		_ = health.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return nil, nil, nil, fmt.Errorf("MASQUE H2 HTTP/2 preface: %w", err)
	}

	pool.slot.Store(cc)
	if !health.start(cc) {
		_ = cc.Close()
		return nil, nil, nil, net.ErrClosed
	}

	additionalHeaders := http.Header{
		"User-Agent": []string{""},
	}

	h2Headers := additionalHeaders.Clone()
	h2Headers.Set("Capsule-Protocol", "?1")
	h2Headers.Set("cf-connect-proto", "cf-connect-ip")
	h2Headers.Set("pq-enabled", "false")

	measure.mark("connect_ip")
	ipConn, rsp, err := dialH2(ctx, tr, template, h2Headers)
	if err != nil {
		_ = cc.Close()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if strings.Contains(err.Error(), "tls: access denied") {
			return nil, nil, nil, errors.New("login failed! Please double-check if your tls key and cert is enrolled in the Cloudflare Access service")
		}
		return nil, nil, rsp, fmt.Errorf("failed to dial connect-ip over HTTP/2: %w", err)
	}

	if rsp.StatusCode != http.StatusOK {
		_ = ipConn.Close()
		_ = cc.Close()
		return nil, nil, rsp, fmt.Errorf("failed to dial connect-ip: %v", rsp.Status)
	}

	measure.mark("ready")
	stopped := stopClose()
	if !stopped || ctx.Err() != nil {
		_ = cc.Close()
		_ = ipConn.Close()
		err := ctx.Err()
		if err == nil {
			err = context.Canceled
		}
		return nil, nil, rsp, fmt.Errorf("MASQUE H2 CONNECT canceled: %w", err)
	}
	if health.stopped() {
		_ = cc.Close()
		_ = ipConn.Close()
		return nil, nil, rsp, net.ErrClosed
	}
	measure.mark("established")
	return h2SessionCloser(cc, ipConn), ipConn, rsp, nil
}

func dialH2(ctx context.Context, rt http.RoundTripper, template *uritemplate.Template, additionalHeaders http.Header) (*h2IpConn, *http.Response, error) {
	if len(template.Varnames()) > 0 {
		return nil, nil, errors.New("connect-ip: IP flow forwarding not supported")
	}

	u, err := url.Parse(template.Raw())
	if err != nil {
		return nil, nil, fmt.Errorf("connect-ip: failed to parse URI: %w", err)
	}

	reqCtx, cancel := context.WithCancel(context.Background())

	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, u.String(), pr)
	if err != nil {
		cancel()
		_ = pr.Close()
		_ = pw.Close()
		return nil, nil, fmt.Errorf("connect-ip: failed to create request: %w", err)
	}
	req.Host = authorityFromURL(u)
	req.ContentLength = -1
	req.Header = make(http.Header)
	for k, v := range additionalHeaders {
		req.Header[k] = v
	}

	stop := context.AfterFunc(ctx, cancel)
	rsp, err := rt.RoundTrip(req)
	stopped := stop()
	if err == nil && (!stopped || ctx.Err() != nil) {
		err = ctx.Err()
		if err == nil {
			err = context.Canceled
		}
	}
	// Release request-side waiters before closing the response. A body
	// may wait for the request stream to finish during Close.
	if err == nil && (rsp == nil || rsp.Body == nil) {
		err = errors.New("incomplete HTTP/2 response")
	}
	if err != nil || rsp.StatusCode < 200 || rsp.StatusCode > 299 {
		cancel()
		_ = pr.Close()
		_ = pw.Close()
		if rsp != nil && rsp.Body != nil {
			_ = rsp.Body.Close()
		}
		if err != nil {
			return nil, rsp, fmt.Errorf("connect-ip: failed to send request: %w", err)
		}
		return nil, rsp, fmt.Errorf("connect-ip: server responded with %d", rsp.StatusCode)
	}

	stream := &h2DatagramStream{
		requestBody:  pw,
		responseBody: rsp.Body,
		cancel:       cancel,
	}
	return &h2IpConn{
		str:       stream,
		closeChan: make(chan struct{}),
	}, rsp, nil
}

func authorityFromURL(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	host := u.Hostname()
	if host == "" {
		return u.Host
	}
	return net.JoinHostPort(host, "443")
}

type h2IpConn struct {
	str *h2DatagramStream

	mu sync.Mutex

	closeChan      chan struct{}
	closeErr       error
	closeOnce      sync.Once
	streamCloseErr error
}

func (c *h2IpConn) ReadPacket() (b []byte, err error) {
start:
	data, err := c.str.ReceiveDatagram(context.Background())
	if err != nil {
		defer func() {
			_ = c.Close()
		}()
		select {
		case <-c.closeChan:
			return nil, c.closeErr
		default:
			return nil, err
		}
	}
	if err := c.handleIncomingProxiedPacket(data); err != nil {
		goto start
	}
	return data, nil
}

func (c *h2IpConn) handleIncomingProxiedPacket(data []byte) error {
	return validateIPPacket(data)
}

func (c *h2IpConn) WritePacket(b []byte) (icmp []byte, err error) {
	data, err := c.composeDatagram(b)
	if err != nil {
		return nil, nil
	}
	if err := c.str.SendDatagram(data); err != nil {
		select {
		case <-c.closeChan:
			return nil, c.closeErr
		default:
			return nil, err
		}
	}
	return nil, nil
}

func (c *h2IpConn) composeDatagram(b []byte) ([]byte, error) {
	if err := validateIPPacket(b); err != nil {
		return nil, err
	}
	// Do not mutate the caller's packet when a write fails.
	b = append([]byte(nil), b...)
	switch ipVersion(b) {
	case 4:
		if b[8] <= 1 {
			return nil, errors.New("connect-ip: datagram TTL too small")
		}
		b[8]--
		headerLen := int(b[0]&15) * 4
		binary.BigEndian.PutUint16(b[10:12], ipv4HeaderChecksum(b[:headerLen]))
	case 6:
		if b[7] <= 1 {
			return nil, errors.New("connect-ip: datagram Hop Limit too small")
		}
		b[7]--
	}
	return b, nil
}

func (c *h2IpConn) Close() error {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		c.closeErr = net.ErrClosed
		close(c.closeChan)
		c.mu.Unlock()
		c.streamCloseErr = c.str.Close()
	})
	return c.streamCloseErr
}

func ipVersion(b []byte) uint8 { return b[0] >> 4 }

func ipv4HeaderChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for (sum >> 16) > 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

type h2DatagramStream struct {
	requestBody  *io.PipeWriter
	responseBody io.ReadCloser
	cancel       context.CancelFunc

	readMu  sync.Mutex
	writeMu sync.Mutex
}

func (s *h2DatagramStream) ReceiveDatagram(_ context.Context) ([]byte, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	reader := quicvarint.NewReader(s.responseBody)
	for {
		capsuleType, err := quicvarint.Read(reader)
		if err != nil {
			return nil, err
		}
		payloadLen, err := quicvarint.Read(reader)
		if err != nil {
			return nil, err
		}
		if payloadLen > maxH2CapsulePayload {
			return nil, errors.New("connect-ip: oversized HTTP/2 capsule")
		}
		if capsuleType != h2DatagramCapsuleType {
			if _, err := io.CopyN(io.Discard, reader, int64(payloadLen)); err != nil {
				return nil, err
			}
			continue
		}
		payload := make([]byte, int(payloadLen))
		_, err = io.ReadFull(reader, payload)
		if err != nil {
			return nil, err
		}
		return payload, nil
	}
}

func (s *h2DatagramStream) SendDatagram(data []byte) error {
	if len(data) > maxH2CapsulePayload {
		return errors.New("connect-ip: oversized HTTP/2 datagram")
	}
	frame := make([]byte, 0, quicvarint.Len(h2DatagramCapsuleType)+quicvarint.Len(uint64(len(data)))+len(data))
	frame = quicvarint.Append(frame, h2DatagramCapsuleType)
	frame = quicvarint.Append(frame, uint64(len(data)))
	frame = append(frame, data...)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.requestBody.Write(frame)
	if err != nil {
		return fmt.Errorf("connect-ip: failed to send datagram capsule: %w", err)
	}
	return nil
}

func (s *h2DatagramStream) Close() error {
	s.cancel()
	_ = s.requestBody.Close()
	return s.responseBody.Close()
}
