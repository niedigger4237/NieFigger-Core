package adapter

// NFMasqueSessionStatus preserves the five-field local status contract.
// A published session is not proof of internet access. Missing fields are zero.
type NFMasqueSessionStatus struct {
	State                    string
	HTTPMajor                int32
	PublishedAtMillis        int64
	RetryAtMillis            int64
	ConsecutiveSetupFailures int32
}

type NFMasqueSessionStatusProvider interface {
	NFMasqueSessionStatus() NFMasqueSessionStatus
}

// NFMasqueTimings contains optional monotonic durations in nanoseconds.
// A missing measurement is omitted on the wire. Never sum overlapping fields.
type NFMasqueTimings struct {
	OuterNS      int64 `json:"outer_ns,omitempty"`
	TCPNS        int64 `json:"tcp_ns,omitempty"`
	QUICNS       int64 `json:"quic_ns,omitempty"`
	TLSNS        int64 `json:"tls_ns,omitempty"`
	HTTPInitNS   int64 `json:"http_init_ns,omitempty"`
	ConnectIPNS  int64 `json:"connect_ip_ns,omitempty"`
	ReadyNS      int64 `json:"ready_ns,omitempty"`
	AttemptNS    int64 `json:"attempt_ns,omitempty"`
	SetupNS      int64 `json:"setup_ns,omitempty"`
	FirstWriteNS int64 `json:"first_write_ns,omitempty"`
	FirstReadNS  int64 `json:"first_read_ns,omitempty"`
}

// NFMasqueSessionDiagnostics is a by-value snapshot. Only closed categories,
// status codes, times and counters cross the observer boundary.
type NFMasqueSessionDiagnostics struct {
	Version                  int32           `json:"version"`
	State                    string          `json:"state"`
	Requested                string          `json:"requested,omitempty"`
	AttemptHTTP              int32           `json:"attempt_http,omitempty"`
	HTTPMajor                int32           `json:"http_major,omitempty"`
	AutoState                string          `json:"auto_state,omitempty"`
	FallbackReason           string          `json:"fallback_reason,omitempty"`
	LastError                string          `json:"last_error,omitempty"`
	LastErrorStage           string          `json:"last_error_stage,omitempty"`
	Attempts                 int64           `json:"attempts"`
	RoundAttempts            int32           `json:"round_attempts"`
	ConnectStatus            int32           `json:"connect_status,omitempty"`
	SessionID                int64           `json:"session_id,omitempty"`
	PublishedAtMillis        int64           `json:"published_at_ms,omitempty"`
	RetryAtMillis            int64           `json:"retry_at_ms,omitempty"`
	ConsecutiveSetupFailures int32           `json:"consecutive_setup_failures"`
	LocalSettings            string          `json:"local_settings,omitempty"`
	CloseCompleted           bool            `json:"close_completed"`
	CloseFailed              bool            `json:"close_failed"`
	Timings                  NFMasqueTimings `json:"timings"`
}

type NFMasqueSessionDiagnosticsProvider interface {
	NFMasqueSessionDiagnostics() NFMasqueSessionDiagnostics
}
