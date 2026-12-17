package adapter

import (
	"context"
	"errors"
)

// NativeNetworkRecovery is an optional synchronous local recovery contract.
// Its caller must own the lifetime and dispatch exactly once instead of the
// legacy hooks. Success is not a remote handshake or reachability guarantee.
// No implementation should add probes or a second native recovery owner.
type NativeNetworkRecovery interface {
	RecoverNetwork(context.Context) error
}

var (
	ErrNativeRecoveryNotReady = errors.New("native recovery not ready")
	ErrNativeRecoveryUnsupported = errors.New("native recovery unsupported")
)
