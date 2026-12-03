package dialer

import (
 "context"
 "errors"
 "net"
 "syscall"
 "testing"
 "time"

 tun "github.com/sagernet/sing-tun"
)

func TestNFPatch0019RootDialRecovery(t *testing.T) {
 calls := 0
 left, right := net.Pipe()
 defer left.Close()
 defer right.Close()
 conn, err := nfRetryRootDial(context.Background(), func(context.Context) (net.Conn,error) {
  calls++
  if calls == 1 { return nil, &net.OpError{Op:"dial", Err:syscall.ENETUNREACH} }
  return left,nil
 })
 if err != nil || conn != left || calls != 2 { t.Fatalf("recovery failed: %d %v", calls,err) }
}

func TestNFPatch0019RootDialPermanentError(t *testing.T) {
 calls := 0
 _, err := nfRetryRootDial(context.Background(), func(context.Context) (net.Conn,error) {
  calls++
  return nil,syscall.ECONNREFUSED
 })
 if calls != 1 || !errors.Is(err,syscall.ECONNREFUSED) { t.Fatal("permanent error retried") }
}

func TestNFPatch0019RootDialCancellation(t *testing.T) {
 ctx,cancel := context.WithTimeout(context.Background(),30*time.Millisecond)
 defer cancel()
 calls := 0
 _,err := nfRetryRootDial(ctx,func(context.Context)(net.Conn,error){
  calls++
  return nil,syscall.ENETUNREACH
 })
 if calls != 1 || !errors.Is(err,context.DeadlineExceeded) { t.Fatalf("cancellation failed: %d %v",calls,err) }
}

func TestNFPatch0019RootDialRetryLimit(t *testing.T) {
 calls := 0
 _,err := nfRetryRootDial(context.Background(),func(context.Context)(net.Conn,error){
  calls++
  return nil,syscall.ENETUNREACH
 })
 if calls < 2 || calls > 4 || !errors.Is(err,syscall.ENETUNREACH) { t.Fatalf("retry budget failed: %d %v",calls,err) }
}

func TestNFPatch0019RootDialErrorClassification(t *testing.T) {
	for _, err := range []error{tun.ErrNoRoute, syscall.ENETUNREACH, syscall.EHOSTUNREACH, syscall.ENODEV} {
		if !nfRootRouteUnavailable(&net.OpError{Op: "dial", Err: err}) {
			t.Fatalf("transient route error not recognized: %v", err)
		}
	}
	for _, err := range []error{nil, syscall.ECONNREFUSED, syscall.EACCES, context.Canceled, context.DeadlineExceeded} {
		if nfRootRouteUnavailable(err) { t.Fatalf("non-route error retried: %v", err) }
	}
}

func TestNFPatch0019RootDialNoReplayAfterConnection(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	calls := 0
	conn, err := nfRetryRootDial(context.Background(), func(context.Context) (net.Conn, error) {
		calls++
		return left, syscall.ENETUNREACH
	})
	if conn != left || !errors.Is(err, syscall.ENETUNREACH) || calls != 1 {
		t.Fatal("connected socket retried")
	}
}
