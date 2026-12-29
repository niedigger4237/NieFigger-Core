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

// AsyncNativeNetworkRecovery transfers one local operation to the transport's
// existing lifecycle owner. Complete must be called exactly once, must not
// block, and carries the result for this request only. Callers must not invoke
// the legacy hook for an admitted operation.
type AsyncNativeNetworkRecovery interface {
	CanBeginNetworkRecovery() bool
	BeginNetworkRecovery(context.Context, func(error))
}
