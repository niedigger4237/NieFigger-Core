package sudoku

import (
	"context"
	"testing"
)

// A canceled callback must not touch the client (nil in this fixture).
func TestNFRecoverySudokuCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	(&Outbound{}).InterfaceUpdated(ctx)
}
