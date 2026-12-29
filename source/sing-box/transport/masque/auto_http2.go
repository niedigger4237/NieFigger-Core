package masque

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/sagernet/sing/common/logger"
)

// Only used under Tunnel.connectMu. Once an H2 connection succeeds, subsequent
// reconnects use H2 until the tunnel is restarted. No parallel probes.
type autoHTTP2Connector struct {
	h3         tunnelConnectFunc
	h2         tunnelConnectFunc
	timeout    time.Duration
	h3Timeout  time.Duration
	logger     logger.ContextLogger
	preferH2   bool
	onFallback func(error)
}

// Default Auto startup should not hold application traffic for the full
// manual handshake budget. Explicit handshake timeouts remain authoritative.
func autoH3Timeout(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	return 3 * time.Second
}

func (a *autoHTTP2Connector) connect(ctx context.Context) (io.Closer, IpConn, *http.Response, error) {
	attempt := func(dial tunnelConnectFunc, timeout time.Duration) (io.Closer, IpConn, *http.Response, error) {
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		closer, conn, rsp, err := dial(attemptCtx)
		if err == nil && attemptCtx.Err() != nil {
			err = attemptCtx.Err()
		}
		if err == nil && (closer == nil || conn == nil || rsp == nil || rsp.StatusCode != http.StatusOK) {
			err = errors.New("MASQUE CONNECT did not return a complete HTTP 200 session")
		}
		if err != nil {
			if closer != nil {
				_ = closer.Close()
			}
			if conn != nil {
				_ = conn.Close()
			}
			return nil, nil, rsp, err
		}
		return closer, conn, rsp, nil
	}
	if a.preferH2 {
		return attempt(a.h2, a.timeout)
	}
	h3Timeout := a.h3Timeout
	if h3Timeout <= 0 {
		h3Timeout = a.timeout
	}
	closer, conn, rsp, err := attempt(a.h3, h3Timeout)
	if err == nil || ctx.Err() != nil || !isHTTP2FallbackEligible(rsp, err) {
		return closer, conn, rsp, err
	}
	a.logger.NoticeContext(ctx, "MASQUE HTTP/3 unavailable; trying HTTP/2")
	h3Err := err
	if a.onFallback != nil {
		a.onFallback(err)
	}
	closer, conn, rsp, err = attempt(a.h2, a.timeout)
	if err != nil {
		return nil, nil, rsp, errors.Join(h3Err, err)
	}
	if err == nil {
		a.preferH2 = true
		a.logger.NoticeContext(ctx, "MASQUE HTTP/2 selected for this tunnel")
	}
	return closer, conn, rsp, err
}

// Never downgrade after any HTTP response, a cancellation, a TLS pin failure,
// an application/QUIC protocol error or other ambiguous failure. Only explicit
// network reachability errors or a timeout before a response qualify.
func isHTTP2FallbackEligible(rsp *http.Response, err error) bool {
	if rsp != nil || err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
