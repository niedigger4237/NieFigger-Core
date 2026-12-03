package xhttp

import (
    "context"
    "time"
)

func nfWaitPacketUpload(ctx context.Context, delay time.Duration) bool {
    if ctx.Err() != nil { return false }
    if delay <= 0 { return true }
    timer := time.NewTimer(delay)
    defer timer.Stop()
    select {
    case <-ctx.Done():
        return false
    case <-timer.C:
        return ctx.Err() == nil
    }
}
