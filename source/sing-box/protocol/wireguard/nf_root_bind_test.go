package wireguard

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"
)

func TestNFPatch0020RootBindRetry(t *testing.T) {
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

func TestNFPatch0020RootBindPermanentFailure(t *testing.T) {
	n, err := nfRetryRootBind(context.Background(), func() error { return syscall.EACCES },
		func(context.Context, time.Duration) error { return nil })
	if n != 1 || !errors.Is(err, syscall.EACCES) {
		t.Fatalf("attempts=%d error=%v", n, err)
	}
}

func TestNFPatch0020RootBindLimit(t *testing.T) {
	n, err := nfRetryRootBind(context.Background(), func() error { return syscall.ENODEV },
		func(context.Context, time.Duration) error { return nil })
	if n != 4 || !errors.Is(err, syscall.ENODEV) {
		t.Fatalf("attempts=%d error=%v", n, err)
	}
}

func TestNFPatch0020RootBindCancelled(t *testing.T) {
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

func TestNFPatch0020RootBindNetworkChange(t *testing.T) {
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

func TestNFPatch0020RootBindTransientClassification(t *testing.T) {
	for _, err := range []error{tun.ErrNoRoute, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENODEV, syscall.EADDRNOTAVAIL, syscall.ENETDOWN} {
		if !nfRootBindTransient(fmt.Errorf("bind: %w", err)) {
			t.Fatalf("transient bind failure not recognized: %v", err)
		}
	}
	for _, err := range []error{nil, syscall.EACCES, syscall.ECONNREFUSED, context.Canceled, context.DeadlineExceeded} {
		if nfRootBindTransient(err) { t.Fatalf("non-transient error retried: %v", err) }
	}
}

func TestNFPatch0020RootBindRetrySchedule(t *testing.T) {
	want := []time.Duration{150*time.Millisecond, 250*time.Millisecond, 500*time.Millisecond, time.Second}
	var got []time.Duration
	n, err := nfRetryRootBind(context.Background(), func() error { return tun.ErrNoRoute }, func(_ context.Context, delay time.Duration) error {
		got = append(got, delay)
		return nil
	})
	if n != len(want) || !errors.Is(err, tun.ErrNoRoute) || len(got) != len(want) { t.Fatalf("schedule: %v %d %v", got, n, err) }
	for i := range want {
		if got[i] != want[i] { t.Fatalf("attempt %d delay=%v want=%v", i, got[i], want[i]) }
	}
}
