//go:build with_utls

package xhttp

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
)

func TestNFPatch0014AutoMode(t *testing.T) {
	for _, tc := range []struct {
		mode string
		reality, download bool
		want string
	}{
		{"auto", false, false, "packet-up"},
		{"auto", false, true, "packet-up"},
		{"auto", true, false, "stream-one"},
		{"auto", true, true, "stream-up"},
		{"", false, false, "packet-up"},
		{"", true, true, "stream-up"},
		{"packet-up", true, false, "packet-up"},
		{"stream-up", false, false, "stream-up"},
		{"stream-one", false, false, "stream-one"},
	} {
		if got := resolveClientMode(tc.mode, tc.reality, tc.download); got != tc.want {
			t.Fatalf("mode %q reality %v download %v: got %q want %q", tc.mode, tc.reality, tc.download, got, tc.want)
		}
	}
}

func TestNFPatch0014RealityMarker(t *testing.T) {
	reality := &tls.RealityClientConfig{}
	for _, tc := range []struct {
		config tls.Config
		want bool
	}{
		{nil, false},
		{&tls.STDClientConfig{}, false},
		{&tls.UTLSClientConfig{}, false},
		{reality, true},
		{&tls.KTLSClientConfig{Config: reality}, true},
		{&tls.KTLSClientConfig{Config: &tls.STDClientConfig{}}, false},
		{&tls.KTLSClientConfig{}, false},
	} {
		if got := isRealityTLS(tc.config); got != tc.want {
			t.Fatalf("type %T: reality=%v want %v", tc.config, got, tc.want)
		}
	}
}

type nf014Dialer struct {
	DialerClient
	streams int
}

func (d *nf014Dialer) OpenStream(_ context.Context, _, _ string, body io.Reader, _ bool) (io.ReadCloser, net.Addr, net.Addr, error) {
	d.streams++
	if closer, ok := body.(io.Closer); ok {
		_ = closer.Close()
	}
	return io.NopCloser(strings.NewReader("")), nil, nil, nil
}

func TestNFPatch0014PoolSelection(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		split bool
		wantMainStreams, wantDownStreams int
	}{
		{"one", "stream-one", false, 1, 0},
		{"shared", "stream-up", false, 2, 0},
		{"split", "stream-up", true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main, down := &nf014Dialer{}, &nf014Dialer{}
			mainLease, downLease := &XmuxClient{}, &XmuxClient{}
			mainCalls, downCalls := 0, 0
			c := &Client{
				options: &option.V2RayXHTTPOptions{Mode: tc.mode},
				getHTTPClient: func() (DialerClient, *XmuxClient) {
					mainCalls++
					mainLease.AddOpenUsage(1)
					return main, mainLease
				},
				getHTTPClient2: func() (DialerClient, *XmuxClient) {
					downCalls++
					downLease.AddOpenUsage(1)
					return down, downLease
				},
			}
			if tc.split {
				c.xmuxManager2 = &XmuxManager{}
			}
			conn, err := c.DialContext(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			wantDownCalls := 0
			if tc.split {
				wantDownCalls = 1
			}
			if mainCalls != 1 || downCalls != wantDownCalls || main.streams != tc.wantMainStreams || down.streams != tc.wantDownStreams {
				t.Fatalf("acquisitions %d/%d streams %d/%d", mainCalls, downCalls, main.streams, down.streams)
			}
			if mainLease.GetOpenUsage() != 1 || downLease.GetOpenUsage() != wantDownCalls {
				t.Fatal("incorrect initial logical stream ownership")
			}
			_ = conn.Close()
			if mainLease.GetOpenUsage() != 0 || downLease.GetOpenUsage() != 0 {
				t.Fatal("logical stream ownership leaked")
			}
		})
	}
}
