package dialer

import (
 "context"
 "errors"
 "net"
 "syscall"
 "time"

 tun "github.com/sagernet/sing-tun"
)

const nfRootRetryWindow = time.Second

// Only retry failed socket creation/connect, never an established connection
// or a higher-level protocol operation. Each attempt re-runs interface binding.
func nfRootRouteUnavailable(err error) bool {
 return errors.Is(err, tun.ErrNoRoute) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENODEV)
}

func nfRetryRootDial(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
 conn, err := dial(ctx)
 if conn != nil || !nfRootRouteUnavailable(err) || ctx.Err() != nil { return conn, err }
 retryCtx, cancel := context.WithTimeout(ctx, nfRootRetryWindow)
 defer cancel()
 for _, delay := range []time.Duration{150*time.Millisecond, 250*time.Millisecond, 400*time.Millisecond} {
  timer := time.NewTimer(delay)
  select {
  case <-retryCtx.Done():
   timer.Stop()
   if ctx.Err() != nil { return nil, ctx.Err() }
   return nil, err
  case <-timer.C:
  }
  if retryCtx.Err() != nil {
   if ctx.Err() != nil { return nil, ctx.Err() }
   return nil, err
  }
  conn, err = dial(retryCtx)
  if conn != nil || !nfRootRouteUnavailable(err) { return conn, err }
 }
 return conn, err
}
