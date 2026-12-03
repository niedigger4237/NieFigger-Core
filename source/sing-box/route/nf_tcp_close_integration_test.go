package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing/common/logger"
)

type nf015Conn struct {
	net.Conn
	halfCloseErr error
	halfCloses, closes int
}

func (c *nf015Conn) CloseWrite() error {
	c.halfCloses++
	return c.halfCloseErr
}

func (c *nf015Conn) Close() error {
	c.closes++
	return nil
}

type nf015Logger struct {
	logger.ContextLogger
	level, message string
}

func (l *nf015Logger) DebugContext(_ context.Context, args ...any) {
	l.level, l.message = "debug", fmt.Sprint(args...)
}
func (l *nf015Logger) ErrorContext(_ context.Context, args ...any) {
	l.level, l.message = "error", fmt.Sprint(args...)
}
func (l *nf015Logger) TraceContext(_ context.Context, args ...any) {
	l.level, l.message = "trace", fmt.Sprint(args...)
}

func TestNFPatch0015FinishConnectionCopyDiagnostics(t *testing.T) {
	disconnected := &net.OpError{Op: "close", Net: "tcp", Err: errors.New("endpoint not connected")}
	reset := &net.OpError{Op: "close", Net: "tcp", Err: errors.New("connection reset by peer")}
	for _, tc := range []struct {
		name string
		copyErr, halfErr error
		direction bool
		level string
	}{
		{"upload-half-close", nil, disconnected, false, "debug"},
		{"download-half-close", nil, disconnected, true, "debug"},
		{"copy-error", disconnected, nil, false, "error"},
		{"other-half-close-error", nil, reset, true, "error"},
		{"successful-copy", nil, nil, false, "debug"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &nf015Logger{}
			m := &ConnectionManager{logger: l}
			src := &nf015Conn{}
			dst := &nf015Conn{halfCloseErr: tc.halfErr}
			var done atomic.Bool
			done.Store(true)
			var calls int
			var closeErr error
			m.finishConnectionCopy(context.Background(), src, dst, tc.copyErr, tc.direction, &done, func(err error) {
				calls++
				closeErr = err
			})
			wantErr := tc.copyErr
			wantHalfCloses := 0
			if tc.copyErr == nil {
				wantErr = tc.halfErr
				wantHalfCloses = 1
			}
			if calls != 1 || closeErr != wantErr || src.closes == 0 || dst.closes == 0 || dst.halfCloses != wantHalfCloses {
				t.Fatalf("cleanup/callback changed: calls=%d err=%v closes=%d/%d half=%d", calls, closeErr, src.closes, dst.closes, dst.halfCloses)
			}
			if l.level != tc.level {
				t.Fatalf("level=%q message=%q want %q", l.level, l.message, tc.level)
			}
			wantDiagnostic := tc.copyErr == nil && tc.halfErr == disconnected
			if strings.Contains(l.message, "during half-close") != wantDiagnostic {
				t.Fatalf("unexpected half-close classification: %q", l.message)
			}
			direction := "upload"
			if tc.direction { direction = "download" }
			if !strings.Contains(l.message, direction) {
				t.Fatalf("wrong direction: %q", l.message)
			}
		})
	}
}
