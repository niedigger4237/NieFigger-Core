package group

import (
	"slices"
	"time"

	"github.com/sagernet/sing-box/protocol/group/autoselect"
	N "github.com/sagernet/sing/common/network"
)

// AutoSelectStatus uses runtime tags in the pools to match Clash's "all".
// Only provider tags and measurements are exposed, never probe URLs or costs.
type AutoSelectStatus struct {
	Strategy string                   `json:"strategy"`
	Observer string                   `json:"observer"`
	State    string                   `json:"state"`
	Members  []AutoSelectMemberStatus `json:"members"`
	TCPPool  []string                 `json:"tcp_pool"`
	UDPPool  []string                 `json:"udp_pool"`
}

type AutoSelectMemberStatus struct {
	Tag         string     `json:"tag"`
	Outbound    string     `json:"outbound"`
	Networks    []string   `json:"networks"`
	State       string     `json:"state"`
	LastCheck   *time.Time `json:"last_check,omitempty"`
	Samples     int        `json:"samples"`
	Failures    int        `json:"failures"`
	DelayMS     *int64     `json:"delay_ms,omitempty"`
	DeviationMS *int64     `json:"deviation_ms,omitempty"`
}

// Status takes one consistent observation snapshot for both networks and all
// members. It never draws a member, advances roundRobin or schedules a probe.
func (s *AutoSelect) Status() (AutoSelectStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	status := AutoSelectStatus{
		Strategy: s.plan.strategy, Observer: "none", State: "inactive",
		TCPPool: []string{}, UDPPool: []string{},
	}
	switch s.plan.observer.Mode {
	case autoselect.Observatory:
		status.Observer = "observatory"
	case autoselect.BurstObservatory:
		status.Observer = "burstObservatory"
	}
	if s.bound == nil {
		return status, nil
	}
	var reports []autoselect.Observation
	var last map[string]time.Time
	if s.ready() {
		status.State = "running"
		if s.observer != nil {
			reports, last = s.observer.Status()
		}
		for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
			pool, err := s.pool(network, reports)
			if err != nil {
				return AutoSelectStatus{}, err
			}
			for _, tag := range pool {
				rt := s.bound.byTag[tag].Tag()
				if network == N.NetworkTCP {
					status.TCPPool = append(status.TCPPool, rt)
				} else {
					status.UDPPool = append(status.UDPPool, rt)
				}
			}
		}
	} else if !s.closed && s.paused != nil && s.paused.IsPaused() {
		status.State = "paused"
	}
	byTag := make(map[string]autoselect.Observation, len(reports))
	for _, r := range reports {
		byTag[r.Tag] = r
	}
	for _, m := range s.bound.members {
		item := AutoSelectMemberStatus{Tag: m.Tag, Outbound: m.Outbound.Tag(), Networks: slices.Clone(m.Outbound.Network()), State: "pending"}
		if at, ok := last[m.Tag]; ok {
			item.LastCheck = &at
		}
		r, ok := byTag[m.Tag]
		item.Samples, item.Failures = r.All, r.Failed
		switch {
		case status.State != "running":
			item.State = status.State
		case s.observer == nil:
			item.State = "unmonitored"
		case !ok && item.LastCheck != nil:
			item.State = "expired"
		case ok && r.Failed == r.All:
			item.State = "unavailable"
		case ok:
			item.State = "available"
			delay, deviation := r.Average.Milliseconds(), r.Deviation.Milliseconds()
			item.DelayMS, item.DeviationMS = &delay, &deviation
		}
		status.Members = append(status.Members, item)
	}
	return status, nil
}
