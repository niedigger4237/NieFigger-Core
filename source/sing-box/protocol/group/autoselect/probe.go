package autoselect

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
)

type probeTarget struct {
	request  *http.Request
	address  M.Socksaddr
	readBody bool
}

func newProbeTarget(rawURL, method string, burst bool) (*probeTarget, error) {
	if method != http.MethodGet && method != http.MethodHead {
		return nil, errors.New("unsupported observation method")
	}
	// Do not include subscription URLs or credentials in diagnostic errors.
	invalid := errors.New("invalid observation URL")
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, invalid
	}
	if u.User != nil || u.Fragment != "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, invalid
	}
	var port uint16
	switch u.Scheme {
	case "http":
		port = 80
	case "https":
		port = 443
	default:
		return nil, invalid
	}
	if u.Port() != "" {
		n, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || n == 0 {
			return nil, invalid
		}
		port = uint16(n)
	}
	addr := M.ParseSocksaddrHostPort(u.Hostname(), port)
	if !addr.IsIP() && !M.IsDomainName(addr.Fqdn) {
		return nil, invalid
	}
	req := &http.Request{Method: method, URL: u, Host: u.Host, Header: make(http.Header)}
	return &probeTarget{request: req, address: addr, readBody: burst && method == http.MethodGet}, nil
}

// measure dials synchronously through the member with the actual probe
// context. Transport normally detaches dial cancellation from the request.
// Supplying the existing connection also keeps local DNS and environment
// proxies out of the path. One RoundTrip never follows a redirect.
func (p *probeTarget) measure(parent context.Context, out adapter.Outbound, timeout time.Duration) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	req := p.request.Clone(ctx)
	start := time.Now()
	conn, err := out.DialContext(ctx, N.NetworkTCP, p.address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	transport := &http.Transport{
		DisableKeepAlives:  true,
		DisableCompression: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return conn, nil
		},
		TLSClientConfig: &tls.Config{
			Time:    ntp.TimeFuncFromContext(ctx),
			RootCAs: adapter.RootPoolFromContext(ctx),
		},
	}
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	// As in Xray any HTTP response proves reachability. Only burst GET
	// includes the full body in its measurement.
	if p.readBody {
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			return 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return max(time.Since(start), time.Nanosecond), nil
}
