package option

import "github.com/sagernet/sing/common/json/badoption"

type AutoSelectOutboundOptions struct {
	Members   []AutoSelectMember         `json:"members"`
	Strategy  string                     `json:"strategy"`
	Weights   []AutoSelectWeight         `json:"weights,omitempty"`
	LeastLoad *AutoSelectLoadOptions     `json:"least_load,omitempty"`
	Observer  *AutoSelectObserverOptions `json:"observer,omitempty"`
}

type AutoSelectMember struct {
	Tag      string `json:"tag"`
	Outbound string `json:"outbound" reference:"outbound"`
}

type AutoSelectLoadOptions struct {
	Expected  int                  `json:"expected,omitempty"`
	MaxRTT    badoption.Duration   `json:"max_rtt,omitempty"`
	Tolerance float64              `json:"tolerance,omitempty"`
	Baselines []badoption.Duration `json:"baselines,omitempty"`
	Costs     []AutoSelectCost     `json:"costs,omitempty"`
}

type AutoSelectCost struct {
	Regexp bool    `json:"regexp,omitempty"`
	Match  string  `json:"match"`
	Value  float32 `json:"value,omitempty"`
}

type AutoSelectObserverOptions struct {
	Type                 string             `json:"type"`
	Destination          string             `json:"destination,omitempty"`
	Interval             badoption.Duration `json:"interval,omitempty"`
	Timeout              badoption.Duration `json:"timeout,omitempty"`
	Parallelism          int                `json:"parallelism,omitempty"`
	EnableConcurrency    bool               `json:"enable_concurrency,omitempty"`
	Sampling             int                `json:"sampling,omitempty"`
	HTTPMethod           string             `json:"http_method,omitempty"`
	Connectivity         string             `json:"connectivity,omitempty"`
	ConnectivityOutbound string             `json:"connectivity_outbound,omitempty" reference:"outbound"`
}

type AutoSelectWeight struct {
	Tag    string `json:"tag"`
	Weight int64  `json:"weight"`
}
