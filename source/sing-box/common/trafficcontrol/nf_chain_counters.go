package trafficcontrol

import (
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/chainstats"
)

type chainMapping struct {
	target string
	counter *chainstats.Counter
}

// Called once, before the router starts. No locks or allocation on the
// ordinary data path other than the existing tracker counter arrays.
func (m *Manager) ConfigureChainCounters(registry *chainstats.Registry, routes []string, mappings map[string]string) {
	if registry == nil { return }
	if len(routes) > 0 {
		m.chainRoutes = make(map[string]*chainstats.Counter)
		for _, tag := range routes {
			if tag == "" { continue }
			if counter := registry.Register("route:" + tag); counter != nil {
				m.chainRoutes[tag] = counter
			}
		}
	}
	if len(mappings) > 0 {
		m.chainMappings = make(map[string]chainMapping)
		for inbound, target := range mappings {
			if inbound == "" || target == "" { continue }
			if counter := registry.Register("inbound:" + inbound); counter != nil {
				m.chainMappings[inbound] = chainMapping{target, counter}
			}
		}
	}
}

func (m *Manager) chainCounter(info TrackerMetadata) *chainstats.Counter {
	if len(m.chainRoutes) == 0 && len(m.chainMappings) == 0 { return nil }
	inbound := info.Metadata.Inbound
	if mapping, ok := m.chainMappings[inbound]; ok {
		if mapping.target == info.Outbound { return mapping.counter }
		return nil
	}
	// Never attribute an internal external-plugin forwarding connection
	// to a user-visible exit, even if that mapping was not instrumented.
	if strings.HasPrefix(inbound, "c-") && strings.Contains(inbound, "-mapping-") { return nil }
	if tag, dynamic := adapter.PerConnectionCounterTag(info.Metadata.OutboundChain, m.chainRoutes); dynamic {
		return m.chainRoutes[tag]
	}
	return m.chainRoutes[info.Outbound]
}

func (m *Manager) chainCounts(info TrackerMetadata) (up, down []*atomic.Int64) {
	up = []*atomic.Int64{info.Upload}
	down = []*atomic.Int64{info.Download}
	if counter := m.chainCounter(info); counter != nil {
		tx, rx := counter.RoutedCounters()
		up = append(up, tx)
		down = append(down, rx)
	}
	return
}
