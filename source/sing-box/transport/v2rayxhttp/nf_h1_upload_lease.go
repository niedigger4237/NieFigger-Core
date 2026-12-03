package xhttp

import "context"

// The callback owns only the currently borrowed socket. Stop or join it
// before releasing the lease so a late cancellation cannot close a socket
// that has already been borrowed by a different logical stream.
func nfH1UseSocket(ctx context.Context, pool *nfH1UploadPool, conn *H1Conn, operation func() error) error {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		pool.discard(conn)
	})
	err := ctx.Err()
	if err == nil {
		err = operation()
	}
	if !stop() {
		<-done
	}
	if canceled := ctx.Err(); canceled != nil {
		pool.discard(conn)
		return canceled
	}
	if err != nil {
		pool.discard(conn)
	} else {
		pool.release(conn)
	}
	return err
}
