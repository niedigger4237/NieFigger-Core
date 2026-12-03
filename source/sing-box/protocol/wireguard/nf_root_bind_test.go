package wireguard

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"
)

func TestNieFiggerRootBindRetry(t *testing.T) {
	attempts := 0
	n, err := nfRetryRootBind(context.Background(), func() error {
		attempts++
		if attempts < 3 {
			return fmt.Errorf("bind: %w", syscall.ENETUNREACH)
		}
		return nil
	}, func(context.Context, time.Duration) error { return nil })
	if err != nil || n != 3 || attempts != 3 {
		t.Fatalf("attempts=%d calls=%d error=%v", n, attempts, err)
	}
}

func TestNieFiggerRootBindPermanentFailure(t *testing.T) {
	n, err := nfRetryRootBind(context.Background(), func() error { return syscall.EACCES },
		func(context.Context, time.Duration) error { return nil })
	if n != 1 || !errors.Is(err, syscall.EACCES) {
		t.Fatalf("attempts=%d error=%v", n, err)
	}
}

func TestNieFiggerRootBindLimit(t *testing.T) {
	n, err := nfRetryRootBind(context.Background(), func() error { return syscall.ENODEV },
		func(context.Context, time.Duration) error { return nil })
	if n != 4 || !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("attempts=%d error=%v", n, err)
	}
}

func TestNieFiggerRootBindCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	n, err := nfRetryRootBind(ctx, func() error {
		t.Fatal("cancelled handover must not reopen a socket")
		return nil
	}, func(context.Context, time.Duration) error {
		cancel()
		return nil
	})
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("attempts=%d error=%v", n, err)
	}
}

func TestNieFiggerRootBindNetworkChange(t *testing.T) {
	wifi := nfRootBindNetwork{name: "wlan0", index: 23}
	mobile := nfRootBindNetwork{name: "rmnet_data3", index: 26}
	if nfRootBindNeedsReset(wifi, wifi, false) {
		t.Fatal("same interface must not reset a healthy device")
	}
	if !nfRootBindNeedsReset(wifi, mobile, false) || !nfRootBindNeedsReset(mobile, wifi, false) {
		t.Fatal("both directions of handover must reset")
	}
	if !nfRootBindNeedsReset(wifi, wifi, true) {
		t.Fatal("failed or cancelled reset must remain recoverable")
	}
	if nfRootBindNeedsReset(wifi, nfRootBindNetwork{}, true) {
		t.Fatal("missing default interface must not restart")
	}
	if !nfRootBindNeedsReset(wifi, nfRootBindNetwork{name: "wlan0", index: 24}, false) {
		t.Fatal("recreated interface must reset")
	}
}
