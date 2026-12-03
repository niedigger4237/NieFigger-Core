package device

import (
	"context"
	"sync"
	"time"
)

type nfInterfaceCheckKey struct{}

type nfInterfaceCheckRequest struct {
	mu sync.Mutex
	last time.Time
	request func() bool
}

// WithNieFiggerInterfaceCheck is an internal integration hook for a
// supported direct ROOT endpoint. The callback must only enqueue a scan.
func WithNieFiggerInterfaceCheck(ctx context.Context, request func() bool) context.Context {
	if request == nil {
		return ctx
	}
	return context.WithValue(ctx, nfInterfaceCheckKey{}, &nfInterfaceCheckRequest{request: request})
}

// Independent minimum interval: native candidate refills cannot turn
// the fallback into a frequent interface poll. No WireGuard locks held.
func nfRequestInterfaceCheck(ctx context.Context, now time.Time) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	hook, _ := ctx.Value(nfInterfaceCheckKey{}).(*nfInterfaceCheckRequest)
	if hook == nil {
		return false
	}
	hook.mu.Lock()
	if !hook.last.IsZero() && now.Sub(hook.last) < time.Minute {
		hook.mu.Unlock()
		return false
	}
	hook.last = now
	hook.mu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	return hook.request()
}

type nfRootHandoverKey struct{}

// pending must be a nonblocking atomic read: callers may hold device locks.
// Native handover owns this short-lived flag, never a recovery worker.
func WithNieFiggerRootHandover(ctx context.Context, pending func() bool) context.Context {
	if pending == nil {
		return ctx
	}
	return context.WithValue(ctx, nfRootHandoverKey{}, pending)
}

func nfRootHandoverPending(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	pending, _ := ctx.Value(nfRootHandoverKey{}).(func() bool)
	return pending != nil && pending()
}

// Native handover defers new recovery only. A short repair of an
// already failed bind is still subject to generation and lifecycle fences.
func nfRootRecoveryDeferred(ctx context.Context, repair bool) bool {
	return !repair && nfRootHandoverPending(ctx)
}
