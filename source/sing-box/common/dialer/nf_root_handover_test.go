package dialer

import (
 "context"
 "errors"
 "net"
 "syscall"
 "testing"
 "time"
)

func TestNieFiggerRootDialRecovery(t *testing.T) {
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

func TestNieFiggerRootDialPermanentError(t *testing.T) {
 calls := 0
 _, err := nfRetryRootDial(context.Background(), func(context.Context) (net.Conn,error) {
  calls++
  return nil,syscall.ECONNREFUSED
 })
 if calls != 1 || !errors.Is(err,syscall.ECONNREFUSED) { t.Fatal("permanent error retried") }
}

func TestNieFiggerRootDialCancellation(t *testing.T) {
 ctx,cancel := context.WithTimeout(context.Background(),30*time.Millisecond)
 defer cancel()
 calls := 0
 _,err := nfRetryRootDial(ctx,func(context.Context)(net.Conn,error){
  calls++
  return nil,syscall.ENETUNREACH
 })
 if calls != 1 || !errors.Is(err,context.DeadlineExceeded) { t.Fatalf("cancellation failed: %d %v",calls,err) }
}

func TestNieFiggerRootDialRetryLimit(t *testing.T) {
 calls := 0
 _,err := nfRetryRootDial(context.Background(),func(context.Context)(net.Conn,error){
  calls++
  return nil,syscall.ENETUNREACH
 })
 if calls < 2 || calls > 4 || !errors.Is(err,syscall.ENETUNREACH) { t.Fatalf("retry budget failed: %d %v",calls,err) }
}
