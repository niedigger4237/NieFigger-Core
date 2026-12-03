package xhttp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/common/force_close"
	common "github.com/sagernet/sing-box/common/xray"
	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/common/xray/signal/done"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// interface to abstract between use of browser dialer, vs net/http
type DialerClient interface {
	IsClosed() bool
	Close()

	// ctx, url, sessionId, body, uploadOnly
	OpenStream(context.Context, string, string, io.Reader, bool) (io.ReadCloser, net.Addr, net.Addr, error)

	// ctx, url, sessionId, seqStr, payload
	PostPacket(context.Context, string, string, string, buf.MultiBuffer) error
}

// implements xhttp.DialerClient in terms of direct network connections
type DefaultDialerClient struct {
	options     *option.V2RayXHTTPBaseOptions
	client      *http.Client
	closed      bool
	httpVersion string
	// pool of net.Conn, created using dialUploadConn
	uploadRawPool  nfH1UploadPool
	dialUploadConn func(ctxInner context.Context) (net.Conn, error)

	mtx sync.RWMutex
}

func (c *DefaultDialerClient) Close() {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.uploadRawPool.close()
	// Keep http.Client.Transport immutable while requests are running.
	_ = force_close.ResetTransport(c.client.Transport)
}

func (c *DefaultDialerClient) IsClosed() bool {
	c.mtx.RLock()
	defer c.mtx.RUnlock()
	return c.closed
}

func (c *DefaultDialerClient) OpenStream(ctx context.Context, url string, sessionId string, body io.Reader, uploadOnly bool) (io.ReadCloser, net.Addr, net.Addr, error) {
	// The caller context is a dial lifetime, not a stream lifetime. Honor it
	// until acquisition, then keep the existing explicit stream cancellation.
	if err := ctx.Err(); err != nil {
		common.Close(body)
		return nil, nil, nil, err
	}
	if c.IsClosed() {
		common.Close(body)
		return nil, nil, nil, net.ErrClosed
	}
	type acquisition struct {
		remote, local net.Addr
		err error
	}
	acquired := make(chan acquisition, 1)
	var publishOnce sync.Once
	publish := func(result acquisition) {
		publishOnce.Do(func() { acquired <- result })
	}
	reqCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	reqCtx = httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			publish(acquisition{remote: info.Conn.RemoteAddr(), local: info.Conn.LocalAddr()})
		},
	})
	method := "GET"
	if body != nil {
		method = c.options.GetNormalizedUplinkHTTPMethod()
	}
	req, err := http.NewRequestWithContext(reqCtx, method, url, body)
	if err != nil {
		cancel()
		common.Close(body)
		return nil, nil, nil, err
	}
	FillStreamRequest(req, sessionId, "", c.options)
	wrc := &WaitReadCloser{wait: done.New(), Cancel: cancel}
	go func() {
		resp, err := c.client.Do(req)
		if err != nil {
			// Never write to named return values after acquisition.
			publish(acquisition{err: err})
			if !uploadOnly && !errors.Is(err, context.Canceled) {
				c.Close()
			}
			cancel()
			common.Close(body)
			wrc.Close()
			return
		}
		// A custom transport can complete without a GotConn callback.
		// Publish a result rather than leave the caller blocked forever.
		publish(acquisition{})
		if resp.StatusCode != 200 || uploadOnly {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			common.Close(body)
			cancel()
			wrc.Close()
			return
		}
		wrc.Set(resp.Body)
	}()
	select {
	case result := <-acquired:
		if result.err != nil {
			cancel()
			wrc.Close()
			common.Close(body)
			return nil, nil, nil, result.err
		}
		return wrc, result.remote, result.local, nil
	case <-ctx.Done():
		cancel()
		wrc.Close()
		common.Close(body)
		return nil, nil, nil, ctx.Err()
	}
}

func (c *DefaultDialerClient) PostPacket(ctx context.Context, url string, sessionId string, seqStr string, payload buf.MultiBuffer) error {
	method := c.options.GetNormalizedUplinkHTTPMethod()
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		buf.ReleaseMulti(payload)
		return err
	}
	FillPacketRequest(req, sessionId, seqStr, payload, c.options)
	if err := ctx.Err(); err != nil { return err }
	if c.IsClosed() { return net.ErrClosed }
	if c.httpVersion != "1.1" {
		resp, err := c.client.Do(req)
		if err != nil {
			// Cancellation of one logical stream must not retire shared XMUX.
			if ctx.Err() == nil { c.Close() }
			return err
		}
		_, readErr := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if readErr != nil { return readErr }
		if resp.StatusCode != 200 {
			return E.New("bad status code: ", resp.Status)
		}
	} else {
		// stringify the entire HTTP/1.1 request so it can be
		// safely retried. if instead req.Write is called multiple
		// times, the body is already drained after the first
		// request
		requestBuff := new(bytes.Buffer)
		requestBuff.Grow(512 + int(req.ContentLength))
		// Request.Write invokes the context's HTTP trace even for a memory
		// buffer. Serialize a trace-free shallow copy: only the successful
		// raw socket write below may publish WroteRequest. Keep req and
		// the socket operation bound to the original cancellable context.
		if err := req.WithContext(context.Background()).Write(requestBuff); err != nil {
			return err
		}
		for {
			if err := ctx.Err(); err != nil { return err }
			h1UploadConn, err := c.uploadRawPool.take()
			if err != nil { return err }
			newConnection := h1UploadConn == nil
			if newConnection {
				newConn, err := c.dialUploadConn(ctx)
				if err != nil { return err }
				h1UploadConn = NewH1Conn(newConn)
				if !c.uploadRawPool.adopt(h1UploadConn) { return net.ErrClosed }
			}
			retry := false
			err = nfH1UseSocket(ctx, &c.uploadRawPool, h1UploadConn, func() error {
				n, err := h1UploadConn.Write(requestBuff.Bytes())
				if err == nil && n != requestBuff.Len() {
					err = io.ErrShortWrite
				}
				if err != nil {
					// Retry only a stale reused socket before any bytes were sent.
					retry = !newConnection && n == 0
					return err
				}
				// Raw H1 writes bypass net/http. Notify the upload worker so
				// other packets may progress while this request owns its socket.
				if trace := httptrace.ContextClientTrace(ctx); trace != nil && trace.WroteRequest != nil {
					trace.WroteRequest(httptrace.WroteRequestInfo{})
				}
				// Read the response for this request before returning the
				// socket. A later logical stream must not inherit its response.
				for {
					resp, err := http.ReadResponse(h1UploadConn.RespBufReader, req)
					if err != nil {
						return fmt.Errorf("error while reading response: %w", err)
					}
					_, readErr := io.Copy(io.Discard, resp.Body)
					closeErr := resp.Body.Close()
					if readErr != nil {
						return readErr
					}
					if closeErr != nil {
						return closeErr
					}
					if resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
						continue
					}
					if resp.StatusCode != http.StatusOK {
						return fmt.Errorf("got non-200 error response code: %d", resp.StatusCode)
					}
					if resp.Close || req.Close {
						c.uploadRawPool.discard(h1UploadConn)
					}
					return nil
				}
			})
			if err == nil { break }
			if ctx.Err() != nil || !retry { return err }
		}
	}
	return nil
}

type WaitReadCloser struct {
	wait   *done.Instance
	Cancel context.CancelFunc
	reader atomic.Pointer[io.ReadCloser]
}

func (w *WaitReadCloser) Set(rc io.ReadCloser) {
	w.reader.Store(&rc)
	if w.wait.Done() {
		if p := w.reader.Swap(nil); p != nil {
			(*p).Close()
		}
	}
	w.wait.Close()
}

func (w *WaitReadCloser) Read(b []byte) (int, error) {
	rc := w.reader.Load()
	if rc == nil {
		<-w.wait.Wait()
		if rc = w.reader.Load(); rc == nil {
			return 0, io.ErrClosedPipe
		}
	}
	return (*rc).Read(b)
}

func (w *WaitReadCloser) Close() error {
	if w.Cancel != nil {
		w.Cancel()
	}
	w.wait.Close()
	if p := w.reader.Swap(nil); p != nil {
		return (*p).Close()
	}
	return nil
}

func ApplyMetaToRequest(options *option.V2RayXHTTPBaseOptions, req *http.Request, sessionId string, seqStr string) {
	sessionPlacement := options.GetNormalizedSessionPlacement()
	seqPlacement := options.GetNormalizedSeqPlacement()
	sessionKey := options.GetNormalizedSessionKey()
	seqKey := options.GetNormalizedSeqKey()
	if sessionId != "" {
		switch sessionPlacement {
		case option.PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, sessionId)
		case option.PlacementQuery:
			q := req.URL.Query()
			q.Set(sessionKey, sessionId)
			req.URL.RawQuery = q.Encode()
		case option.PlacementHeader:
			req.Header.Set(sessionKey, sessionId)
		case option.PlacementCookie:
			req.AddCookie(&http.Cookie{Name: sessionKey, Value: sessionId})
		}
	}
	if seqStr != "" {
		switch seqPlacement {
		case option.PlacementPath:
			req.URL.Path = appendToPath(req.URL.Path, seqStr)
		case option.PlacementQuery:
			q := req.URL.Query()
			q.Set(seqKey, seqStr)
			req.URL.RawQuery = q.Encode()
		case option.PlacementHeader:
			req.Header.Set(seqKey, seqStr)
		case option.PlacementCookie:
			req.AddCookie(&http.Cookie{Name: seqKey, Value: seqStr})
		}
	}
}

func appendToPath(path, value string) string {
	if strings.HasSuffix(path, "/") {
		return path + value
	}
	return path + "/" + value
}
