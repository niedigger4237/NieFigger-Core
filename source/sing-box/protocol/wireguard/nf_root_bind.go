package wireguard

import (
	"context"
	"errors"
	"syscall"
	"time"

	"github.com/sagernet/sing-tun"
)

func nfRootBindWait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}

func nfRootBindTransient(err error) bool {
	return errors.Is(err, tun.ErrNoRoute) || errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENODEV) ||
		errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENETDOWN)
}

// Wait for routes to settle. Reopen only on a transient bind failure.
func nfRetryRootBind(ctx context.Context, update func() error, wait func(context.Context, time.Duration) error) (int, error) {
	delays := [...]time.Duration{150 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond, time.Second}
	var err error
	for i, delay := range delays {
		if e := ctx.Err(); e != nil {
			return i, e
		}
		if e := wait(ctx, delay); e != nil {
			return i, e
		}
		if e := ctx.Err(); e != nil {
			return i, e
		}
		err = update()
		if err == nil || !nfRootBindTransient(err) {
			return i + 1, err
		}
	}
	return len(delays), err
}

type nfRootBindNetwork struct {
	name  string
	index int
}

func nfRootBindNeedsReset(previous, current nfRootBindNetwork, dirty bool) bool {
	return current.name != "" && current.index > 0 && (dirty || previous != current)
}
