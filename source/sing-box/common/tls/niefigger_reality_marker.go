//go:build with_utls

package tls

// IsRealityClient lets transports resolve protocol defaults without relying on
// fingerprint names or importing build-tag-specific types.
func (e *RealityClientConfig) IsRealityClient() bool { return true }
