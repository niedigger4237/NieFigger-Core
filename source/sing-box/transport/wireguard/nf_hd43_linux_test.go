//go:build with_gvisor && !android

package wireguard

import (
	"context"
	"errors"
	"fmt"
	"github.com/miekg/dns"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/wireguard-go/device"
)

// Simulate loss AFTER a successful UDP send. Never inspect the payload.
type hd43Loss struct {
	net.PacketConn
	dropped atomic.Bool
}

func (s *hd43Loss) WriteTo(p []byte, dst net.Addr) (int, error) {
	if len(p) > device.MessageTransportSize && p[0] == byte(device.MessageTransportType) && s.dropped.CompareAndSwap(false, true) {
		return len(p), nil
	}
	return s.PacketConn.WriteTo(p, dst)
}

type hd43Dialer struct {
	*nfOwnerLoopbackDialer
	wrap func(context.Context, M.Socksaddr) (net.PacketConn, error)
}

func (d *hd43Dialer) ListenPacket(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
	return d.wrap(ctx, dst)
}

func TestHD43FirstDatagramLoss(t *testing.T) {
	for _, path := range []string{"helper", "direct"} {
		t.Run(path, func(t *testing.T) {
			o, _, _ := HDFixture(t)
			original := o.NFHandshakeDetour.Helper
			if path == "direct" {
				original = o.Dialer.ListenPacket
			}
			var s *hd43Loss
			wrap := func(ctx context.Context, dst M.Socksaddr) (net.PacketConn, error) {
				c, err := original(ctx, dst)
				if err != nil {
					return nil, err
				}
				s = &hd43Loss{PacketConn: c}
				return s, nil
			}
			if path == "direct" {
				o.Dialer = &hd43Dialer{o.Dialer.(*nfOwnerLoopbackDialer), wrap}
			} else {
				o.NFHandshakeDetour.Helper = wrap
			}
			e := HDEndpoint(t, o)
			start := time.Now()
			if err := e.StartDetour(t.Context()); err != nil {
				t.Fatalf("lost first datagram: dropped=%t elapsed=%v published=%t", s != nil && s.dropped.Load(), time.Since(start), e.TransportReady())
			}
			if s == nil || !s.dropped.Load() || !e.TransportReady() || e.Lookup(clientTarget.Addr).NFSessionGeneration() != 1 {
				t.Fatal("expected recovery without a new generation")
			}
		})
	}
}

type hd43Recorder struct{ hdRecorder }

func (r *hd43Recorder) Info(args ...any) {
	row := fmt.Sprint(args...)
	if !strings.HasPrefix(row, "HD43 ") && !strings.HasPrefix(row, "HD3 stage=") {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, row)
}

func TestHD43Accounting(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint("lost_", lost), func(t *testing.T) {
			o, _, _ := HDFixture(t)
			r := &hd43Recorder{hdRecorder{ContextLogger: o.Logger}}
			o.Logger = r
			if lost {
				o.Dialer = &hdFaultDialer{nfOwnerLoopbackDialer: o.Dialer.(*nfOwnerLoopbackDialer), mode: "lost-return", direct: make(chan struct{})}
				o.NFHandshakeDetour.Timeout = time.Second
			}
			e := HDEndpoint(t, o)
			err := e.StartDetour(t.Context())
			if !lost && err == nil {
				// A loopback response may reach the DNS reader before the
				// sender returns from WriteTo or the stack finishes Write.
				// FINISH is a snapshot, not a barrier for those goroutines.
				p := &e.hd.bind.raw
				deadline := time.Now().Add(time.Second)
				for p.data.Load() < 2 || p.incoming.Written.Load() < 2 {
					if time.Now().After(deadline) {
						t.Fatal("missing completed direct writes")
					}
					time.Sleep(time.Millisecond)
				}
				e.tracePaths("SETTLED")
			}
			r.mu.Lock()
			lines := strings.Join(r.lines, "\n")
			r.mu.Unlock()
			if strings.ContainsAny(lines, ".:/") || strings.Contains(lines, "invalid") {
				t.Fatal("unapproved diagnostic fields")
			}
			require := func(pattern string) {
				t.Helper()
				if !regexp.MustCompile(pattern).MatchString(lines) {
					t.Fatal("missing diagnostic", pattern)
				}
			}
			require("HD43 dns=HELPER op=VALIDATE writes=1 reads=1 check=OK io=OK context=LIVE")
			require("HD43 path=HELPER phase=FINISH gen=1 .* close=OK")
			if lost {
				if !errors.Is(err, context.DeadlineExceeded) || e.TransportReady() || strings.Contains(lines, "SESSION_CONFIRMED") {
					t.Fatal("no valid direct response")
				}
				require("HD43 dns=DIRECT1 op=READ writes=1 reads=0 check=NONE io=(TIMEOUT|CLOSED|EOF) context=DEADLINE")
				require("HD43 path=DIRECT phase=FINISH gen=1 sent=[1-9][0-9]* data=1 recv=0 .* close=OK")
				require("HD3 stage=TIMEOUT ")
				return
			}
			if err != nil || !e.TransportReady() {
				t.Fatal("transition failed")
			}
			require("HD43 dns=DIRECT1 op=VALIDATE writes=1 reads=1 check=OK")
			require("HD43 dns=DIRECT2 op=VALIDATE writes=1 reads=1 check=OK")
			require("HD43 path=DIRECT phase=FINISH gen=1 .* rejected=0 accepted=[2-9] .* allow=2 .* stack_err=0 fault=NONE close=NONE")
			require("HD43 path=DIRECT phase=SETTLED gen=1 sent=[2-9] data=2 recv=[2-9] .* rejected=0 accepted=[2-9] .* allow=2 stack=2 stack_err=0 fault=NONE close=NONE")
			require("HD3 stage=DIRECT_ACTIVE ")
		})
	}
}

func TestHD43StrictDNS(t *testing.T) {
	q := new(dns.Msg).SetQuestion("example.invalid.", dns.TypeA)
	for _, code := range []string{"SUCCESS", "NXDOMAIN", "FORMAT", "HEADER", "ID", "TRUNCATED", "RCODE", "QUESTION", "CLASS", "TYPE", "EMPTY"} {
		r := new(dns.Msg).SetReply(q)
		r.Question = append([]dns.Question(nil), q.Question...)
		want := code
		switch code {
		case "SUCCESS":
			want = "OK"
		case "NXDOMAIN":
			r.Rcode = dns.RcodeNameError
			want = "OK"
		case "HEADER":
			r.Response = false
		case "ID":
			r.Id++
		case "TRUNCATED":
			r.Truncated = true
		case "RCODE":
			r.Rcode = dns.RcodeServerFailure
		case "QUESTION":
			r.Question[0].Name = "other.invalid."
		case "TYPE":
			r.Question[0].Qtype = dns.TypeAAAA
			want = "QUESTION"
		case "CLASS":
			r.Question[0].Qclass = dns.ClassCHAOS
			want = "QUESTION"
		case "EMPTY":
			r.Question = nil
			want = "QUESTION"
		}
		p, err := r.Pack()
		if err != nil {
			t.Fatal(err)
		}
		if code == "FORMAT" {
			p = p[:3]
		}
		if got := validateInnerDNS(p, q); got != want {
			t.Error(code, got)
		}
	}
}
