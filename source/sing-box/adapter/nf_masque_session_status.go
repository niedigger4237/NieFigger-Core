package adapter

// NFMasqueSessionStatus is a local, passive snapshot, not an assertion of
// internet reachability. Zero timestamps mean unavailable; other timestamps
// are Unix milliseconds. No network addresses or credentials are included.
type NFMasqueSessionStatus struct {
	State                    string
	HTTPMajor                int32
	PublishedAtMillis        int64
	RetryAtMillis            int64
	ConsecutiveSetupFailures int32
}

// NFMasqueSessionStatusProvider is optional. Reading it must not start,
// reconnect, reset, or wait for the establishment of a tunnel.
type NFMasqueSessionStatusProvider interface {
	NFMasqueSessionStatus() NFMasqueSessionStatus
}
