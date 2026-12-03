package xhttp

import (
	"context"
	gotls "crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/congestion"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/common/xray/buf"
	"github.com/sagernet/sing-box/common/xray/net"
	"github.com/sagernet/sing-box/common/xray/pipe"
	"github.com/sagernet/sing-box/common/xray/signal/done"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	sHTTP "github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/service"
	"golang.org/x/net/http2"
)

type Client struct {
	ctx             context.Context
	options         *option.V2RayXHTTPOptions
	baseRequestURL  url.URL
	baseRequestURL2 url.URL
	getHTTPClient   func() (DialerClient, *XmuxClient)
	getHTTPClient2  func() (DialerClient, *XmuxClient)
	xmuxManager     *XmuxManager
	xmuxManager2    *XmuxManager
	poolMu sync.Mutex
	poolGeneration atomic.Uint64
}

func NewClient(ctx context.Context, logger log.ContextLogger, dialer N.Dialer, serverAddr M.Socksaddr, options option.V2RayXHTTPOptions, tlsConfig tls.Config) (adapter.V2RayClientTransport, error) {
	options.Mode = resolveClientMode(options.Mode, isRealityTLS(tlsConfig), options.Download != nil)
	if tlsConfig != nil && len(tlsConfig.NextProtos()) == 0 {
		tlsConfig.SetNextProtos([]string{"h2"})
	}
	if _, err := congestion.NewCongestionControl(options.CongestionController, options.CWND, nil); err != nil {
		return nil, err
	}
	if options.Download != nil {
		if _, err := congestion.NewCongestionControl(options.Download.CongestionController, options.Download.CWND, nil); err != nil {
			return nil, err
		}
	}
	dest := serverAddr
	baseRequestURL, err := getBaseRequestURL(&options.V2RayXHTTPBaseOptions, dest, tlsConfig)
	if err != nil {
		return nil, err
	}
	var xmuxOptions option.V2RayXHTTPXmuxOptions
	if options.Xmux != nil {
		xmuxOptions = *options.Xmux
	}
	xmuxManager := NewXmuxManager(xmuxOptions, func() XmuxConn {
		return createHTTPClient(ctx, dest, dialer, &options.V2RayXHTTPBaseOptions, tlsConfig)
	})
	getHTTPClient := func() (DialerClient, *XmuxClient) {
		xmuxClient := xmuxManager.AcquireXmuxClient(ctx)
		return xmuxClient.XmuxConn.(DialerClient), xmuxClient
	}
	baseRequestURL2 := baseRequestURL
	getHTTPClient2 := getHTTPClient
	var xmuxManager2 *XmuxManager
	if options.Download != nil {
		options2 := options.Download
		dialer2 := dialer
		if options2.Detour != "" {
			var ok bool
			dialer2, ok = service.FromContext[adapter.OutboundManager](ctx).Outbound(options2.Detour)
			if !ok {
				return nil, E.New("outbound detour not found: ", options2.Detour)
			}
		}
		dest2 := options2.ServerOptions.Build()
		var tlsConfig2 tls.Config
		if options2.TLS != nil {
			tlsConfig2, err = tls.NewClient(ctx, logger, options2.Server, common.PtrValueOrDefault(options2.TLS))
			if err != nil {
				return nil, err
			}
		}
		if tlsConfig2 != nil && len(tlsConfig2.NextProtos()) == 0 {
			tlsConfig2.SetNextProtos([]string{"h2"})
		}
		baseRequestURL2, err = getBaseRequestURL(&options2.V2RayXHTTPBaseOptions, dest2, tlsConfig2)
		if err != nil {
			return nil, err
		}
		var xmuxOptions2 option.V2RayXHTTPXmuxOptions
		if options2.Xmux != nil {
			xmuxOptions2 = *options2.Xmux
		}
		xmuxManager2 = NewXmuxManager(xmuxOptions2, func() XmuxConn {
			return createHTTPClient(ctx, dest2, dialer2, &options2.V2RayXHTTPBaseOptions, tlsConfig2)
		})
		getHTTPClient2 = func() (DialerClient, *XmuxClient) {
			xmuxClient2 := xmuxManager2.AcquireXmuxClient(ctx)
			return xmuxClient2.XmuxConn.(DialerClient), xmuxClient2
		}
	}
	return &Client{
		ctx:             ctx,
		options:         &options,
		getHTTPClient:   getHTTPClient,
		getHTTPClient2:  getHTTPClient2,
		baseRequestURL:  baseRequestURL,
		baseRequestURL2: baseRequestURL2,
		xmuxManager:     xmuxManager,
		xmuxManager2:    xmuxManager2,
	}, nil
}

func (c *Client) DialContext(ctx context.Context) (net.Conn, error) {
	options := c.options
	mode := c.options.Mode
	sessionId := ""
	if c.options.Mode != "stream-one" {
		sessionId = GenerateSessionID(&c.options.V2RayXHTTPBaseOptions)
	}
	requestURL := c.baseRequestURL
	requestURL2 := c.baseRequestURL2
	httpClient, xmuxClient, httpClient2, xmuxClient2, generation := c.nfAcquirePair()
	// The manager already reserved each selected client. Shared download
	// uses the same reservation; a separate manager owns its own.
	var closed atomic.Int32
	reader, writer := io.Pipe()
	conn := splitConn{
		writer: writer,
		onClose: func() {
			if closed.Add(1) > 1 {
				return
			}
			if xmuxClient != nil {
				xmuxClient.AddOpenUsage(-1)
			}
			if xmuxClient2 != nil && xmuxClient2 != xmuxClient {
				xmuxClient2.AddOpenUsage(-1)
			}
		},
	}
	var err error
	if mode == "stream-one" {
		requestURL.Path = options.GetNormalizedPath()
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		conn.reader, conn.remoteAddr, conn.localAddr, err = httpClient.OpenStream(ctx, requestURL.String(), sessionId, reader, false)
		if err != nil {
			conn.onClose()
			_ = writer.Close()
			_ = reader.Close()
			if conn.reader != nil {
				_ = conn.reader.Close()
			}
			return nil, err
		}
		return &conn, nil
	} else { // stream-down
		if xmuxClient2 != nil {
			xmuxClient2.LeftRequests.Add(-1)
		}
		conn.reader, conn.remoteAddr, conn.localAddr, err = httpClient2.OpenStream(ctx, requestURL2.String(), sessionId, nil, false)
		if err != nil {
			conn.onClose()
			_ = writer.Close()
			_ = reader.Close()
			if conn.reader != nil {
				_ = conn.reader.Close()
			}
			return nil, err
		}
	}
	if mode == "stream-up" {
		if xmuxClient != nil {
			xmuxClient.LeftRequests.Add(-1)
		}
		_, _, _, err = httpClient.OpenStream(ctx, requestURL.String(), sessionId, reader, true)
		if err != nil {
			conn.onClose()
			_ = writer.Close()
			_ = reader.Close()
			if conn.reader != nil {
				_ = conn.reader.Close()
			}
			return nil, err
		}
		return &conn, nil
	}
	scMaxEachPostBytes := options.GetNormalizedScMaxEachPostBytes()
	scMinPostsIntervalMs := options.GetNormalizedScMinPostsIntervalMs()
	maxUploadSize := int32(scMaxEachPostBytes.Rand())
	// WithSizeLimit(0) will still allow single bytes to pass, and a lot of
	// code relies on this behavior. Subtract 1 so that together with
	// uploadWriter wrapper, exact size limits can be enforced
	// uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(maxUploadSize - 1))
	uploadPipeReader, uploadPipeWriter := pipe.New(pipe.WithSizeLimit(max(0, maxUploadSize-buf.Size)))
	conn.writer = uploadWriter{
		uploadPipeWriter,
		maxUploadSize,
	}
	// Packet-up uploads belong to the logical stream, not the dial context.
	uploadCtx, cancelUploads := context.WithCancel(context.WithoutCancel(ctx))
	previousClose := conn.onClose
	conn.onClose = func() {
		cancelUploads()
		uploadPipeReader.Interrupt()
		previousClose()
	}
	download := conn.reader
	// Keep the worker's current upload client alive independently of the
	// connection reservation, which may be released concurrently on Close.
	if xmuxClient != nil {
		xmuxClient.addHold(1)
	}
	go func() {
		var seq int64
		var lastWrite time.Time
		dynamicHTTPClient := httpClient
		dynamicXmuxClient := xmuxClient
		rotated := false
		releaseWorker := func() {
			if dynamicXmuxClient != nil {
				if rotated { dynamicXmuxClient.AddOpenUsage(-1) } else { dynamicXmuxClient.addHold(-1) }
			}
		}
		defer releaseWorker()
		for uploadCtx.Err() == nil {
			// by offloading the uploads into a buffered pipe, multiple conn.Write
			// calls get automatically batched together into larger POST requests.
			// without batching, bandwidth is extremely limited.
			remainder, err := uploadPipeReader.ReadMultiBuffer()
			if err != nil {
				break
			}
			for uploadCtx.Err() == nil {
				var chunk buf.MultiBuffer
				remainder, chunk = buf.SplitSize(remainder, maxUploadSize)
				if chunk.IsEmpty() {
					break
				}
				wroteRequest := done.New()
				requestCtx := httptrace.WithClientTrace(uploadCtx, &httptrace.ClientTrace{
					WroteRequest: func(httptrace.WroteRequestInfo) {
						wroteRequest.Close()
					},
				})
				seqStr := strconv.FormatInt(seq, 10)
				seq += 1
				if scMinPostsIntervalMs.From > 0 {
					if !nfWaitPacketUpload(uploadCtx, time.Duration(scMinPostsIntervalMs.Rand())*time.Millisecond - time.Since(lastWrite)) {
						buf.ReleaseMulti(chunk)
						break
					}
				}
				if uploadCtx.Err() != nil {
					buf.ReleaseMulti(chunk)
					break
				}
				if c.poolGeneration.Load() != generation {
					buf.ReleaseMulti(chunk)
					cancelUploads()
					uploadPipeReader.Interrupt()
					_ = download.Close()
					break
				}
				lastWrite = time.Now()
				if dynamicXmuxClient != nil && (dynamicXmuxClient.LeftRequests.Add(-1) <= 0 ||
					(dynamicXmuxClient.UnreusableAt != time.Time{} && lastWrite.After(dynamicXmuxClient.UnreusableAt))) {
					nextHTTP, nextXmux, ok := c.nfRotateUpload(uploadCtx, generation)
					if !ok {
						buf.ReleaseMulti(chunk)
						cancelUploads()
						uploadPipeReader.Interrupt()
						_ = download.Close()
						break
					}
					releaseWorker()
					dynamicHTTPClient, dynamicXmuxClient = nextHTTP, nextXmux
					rotated = true
				}
				if uploadCtx.Err() != nil {
					buf.ReleaseMulti(chunk)
					break
				}
				// The worker holds a reservation while adding this request
				// reservation. Rotation or stream close cannot retire an
				// in-flight POST before its own release.
				if dynamicXmuxClient != nil {
					dynamicXmuxClient.addHold(1)
				}
				go func(hClient DialerClient, lease *XmuxClient) {
					if lease != nil {
						defer lease.addHold(-1)
					}
					err := hClient.PostPacket(
						requestCtx,
						requestURL.String(),
						sessionId,
						seqStr,
						chunk,
					)
					wroteRequest.Close()
					if err != nil {
						cancelUploads()
						uploadPipeReader.Interrupt()
						_ = download.Close()
					}
				}(dynamicHTTPClient, dynamicXmuxClient)
				if _, ok := dynamicHTTPClient.(*DefaultDialerClient); ok {
					select {
					case <-wroteRequest.Wait():
					case <-uploadCtx.Done():
					}
				}
			}
			buf.ReleaseMulti(remainder)
		}
	}()
	return &conn, nil
}

// Pair both directions in the same pool generation.
func (c *Client) nfAcquirePair() (DialerClient, *XmuxClient, DialerClient, *XmuxClient, uint64) {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	main, mainLease := c.getHTTPClient()
	down, downLease := main, mainLease
	if c.xmuxManager2 != nil {
		down, downLease = c.getHTTPClient2()
	}
	return main, mainLease, down, downLease, c.poolGeneration.Load()
}

func (c *Client) nfRotateUpload(ctx context.Context, generation uint64) (DialerClient, *XmuxClient, bool) {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	if ctx.Err() != nil || c.poolGeneration.Load() != generation {
		return nil, nil, false
	}
	client, lease := c.getHTTPClient()
	return client, lease, true
}

func (c *Client) Close() error {
	c.poolMu.Lock()
	defer c.poolMu.Unlock()
	c.poolGeneration.Add(1)
	c.xmuxManager.Close()
	if c.xmuxManager2 != nil {
		c.xmuxManager2.Close()
	}
	return nil
}

// Auto follows Xray: REALITY uses stream-one, or stream-up when split.
func resolveClientMode(mode string, reality, download bool) string {
	if mode != "" && mode != "auto" {
		return mode
	}
	if !reality {
		return "packet-up"
	}
	if download {
		return "stream-up"
	}
	return "stream-one"
}

func isRealityTLS(config tls.Config) bool {
	for config != nil {
		if wrapper, ok := config.(*tls.KTLSClientConfig); ok {
			config = wrapper.Config
			continue
		}
		marker, ok := config.(interface{ IsRealityClient() bool })
		return ok && marker.IsRealityClient()
	}
	return false
}

func decideHTTPVersion(tlsConfig tls.Config) string {
	if tlsConfig == nil || len(tlsConfig.NextProtos()) == 0 || tlsConfig.NextProtos()[0] == "http/1.1" {
		return "1.1"
	}
	if tlsConfig.NextProtos()[0] == "h3" {
		return "3"
	}
	return "2"
}

func getBaseRequestURL(options *option.V2RayXHTTPBaseOptions, dest M.Socksaddr, tlsConfig tls.Config) (url.URL, error) {
	var requestURL url.URL
	if tlsConfig == nil {
		requestURL.Scheme = "http"
	} else {
		requestURL.Scheme = "https"
	}
	requestURL.Host = options.Host
	if requestURL.Host == "" && tlsConfig != nil {
		requestURL.Host = tlsConfig.ServerName()
	}
	if requestURL.Host == "" {
		requestURL.Host = dest.AddrString()
	}
	requestURL.Path = options.Path
	if err := sHTTP.URLSetPath(&requestURL, options.Path); err != nil {
		return requestURL, E.New(err, "parse path")
	}
	if !strings.HasPrefix(requestURL.Path, "/") {
		requestURL.Path = "/" + requestURL.Path
	}
	requestURL.Path = options.GetNormalizedPath()
	requestURL.RawQuery = options.GetNormalizedQuery()
	return requestURL, nil
}

func createHTTPClient(ctx context.Context, dest M.Socksaddr, dialer N.Dialer, options *option.V2RayXHTTPBaseOptions, tlsConfig tls.Config) DialerClient {
	httpVersion := decideHTTPVersion(tlsConfig)
	dialContext := func(ctxInner context.Context) (net.Conn, error) {
		conn, err := dialer.DialContext(ctxInner, "tcp", dest)
		if err != nil {
			return nil, err
		}
		if tlsConfig != nil && httpVersion != "3" {
			return tls.ClientHandshake(ctxInner, conn, tlsConfig)
		}
		return conn, nil
	}
	var keepAlivePeriod time.Duration
	if options.Xmux != nil {
		keepAlivePeriod = time.Duration(options.Xmux.HKeepAlivePeriod) * time.Second
	}
	var transport http.RoundTripper
	switch httpVersion {
	case "3":
		if keepAlivePeriod == 0 {
			keepAlivePeriod = net.QuicgoH3KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		congestionControlFactory, _ := congestion.NewCongestionControl(options.CongestionController, options.CWND, ntp.TimeFuncFromContext(ctx))
		quicConfig := &quic.Config{
			MaxIdleTimeout: net.ConnIdleTimeout,
			// these two are defaults of quic-go/http3. the default of quic-go (no
			// http3) is different, so it is hardcoded here for clarity.
			// https://github.com/quic-go/quic-go/blob/b8ea5c798155950fb5bbfdd06cad1939c9355878/http3/client.go#L36-L39
			MaxIncomingStreams: -1,
			KeepAlivePeriod:    keepAlivePeriod,
		}
		transport = &http3.Transport{
			QUICConfig: quicConfig,
			Dial: func(ctx context.Context, addr string, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
				udpConn, dErr := dialer.DialContext(ctx, N.NetworkUDP, dest)
				if dErr != nil {
					return nil, dErr
				}
				conn, dErr := qtls.DialEarly(ctx, udpConn, tlsConfig, cfg)
				if dErr != nil {
					_ = udpConn.Close()
					return nil, dErr
				}
				if congestionControlFactory != nil {
					conn.SetCongestionControl(congestionControlFactory(conn))
				}
				return conn, nil
			},
		}
	case "2":
		if keepAlivePeriod == 0 {
			keepAlivePeriod = net.ChromeH2KeepAlivePeriod
		}
		if keepAlivePeriod < 0 {
			keepAlivePeriod = 0
		}
		transport = &http2.Transport{
			DialTLSContext: func(ctxInner context.Context, network string, addr string, cfg *gotls.Config) (net.Conn, error) {
				return dialContext(ctxInner)
			},
			IdleConnTimeout: net.ConnIdleTimeout,
			ReadIdleTimeout: keepAlivePeriod,
		}
	default:
		httpDialContext := func(ctxInner context.Context, network string, addr string) (net.Conn, error) {
			return dialContext(ctxInner)
		}
		transport = &http.Transport{
			DialTLSContext:  httpDialContext,
			DialContext:     httpDialContext,
			IdleConnTimeout: net.ConnIdleTimeout,
			// chunked transfer download with KeepAlives is buggy with
			// http.Client and our custom dial context.
			DisableKeepAlives: true,
		}
	}
	client := &DefaultDialerClient{
		options: options,
		client: &http.Client{
			Transport: transport,
		},
		httpVersion:    httpVersion,
		dialUploadConn: dialContext,
	}
	return client
}
