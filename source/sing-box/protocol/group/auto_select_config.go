package group

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group/autoselect"
	N "github.com/sagernet/sing/common/network"
)

const (
	leastPing          = "leastPing"
	leastLoad          = "leastLoad"
	random             = "random"
	roundRobin         = "roundRobin"
	weightedRoundRobin = "weightedRoundRobin"
	weightedRandom     = "weightedRandom"
)

type autoSelectPlan struct {
	strategy     string
	weights      map[string]int64
	members      []option.AutoSelectMember
	dependencies []string
	policy       autoselect.Policy
	costs        map[string]float64
	observer     autoselect.ObserverConfig
	control      string
}

func newAutoSelectPlan(tag string, opts option.AutoSelectOutboundOptions) (*autoSelectPlan, error) {
	if strings.TrimSpace(tag) == "" || len(opts.Members) == 0 || len(opts.Members) > autoselect.MaxSamples {
		return nil, errors.New("auto_select requires a tag and 1..1024 members")
	}
	switch opts.Strategy {
	case leastPing, leastLoad:
		if opts.Observer == nil {
			return nil, errors.New("auto_select delay strategies require an observer")
		}
	case random, roundRobin, weightedRoundRobin, weightedRandom:
	default:
		return nil, errors.New("unknown auto_select strategy")
	}
	p := &autoSelectPlan{strategy: opts.Strategy, members: slices.Clone(opts.Members)}
	tags := make(map[string]bool)
	runtimeTags := make(map[string]bool)
	originals := make([]string, 0, len(opts.Members))
	for i, m := range p.members {
		if strings.TrimSpace(m.Tag) == "" || strings.TrimSpace(m.Outbound) == "" || m.Outbound == tag ||
			tags[m.Tag] || runtimeTags[m.Outbound] {
			return nil, fmt.Errorf("invalid, duplicate or self-referencing auto_select member %d", i)
		}
		tags[m.Tag], runtimeTags[m.Outbound] = true, true
		originals = append(originals, m.Tag)
		p.dependencies = append(p.dependencies, m.Outbound)
	}
	var err error
	p.weights, err = validateWeights(opts, tags)
	if err != nil {
		return nil, err
	}
	if load := opts.LeastLoad; load != nil {
		if opts.Strategy != leastLoad {
			return nil, errors.New("least_load settings require leastLoad")
		}
		p.policy = autoselect.Policy{Expected: load.Expected, MaxRTT: load.MaxRTT.Build(), Tolerance: load.Tolerance}
		for _, b := range load.Baselines {
			p.policy.Baselines = append(p.policy.Baselines, b.Build())
		}
		if err := p.policy.Validate(); err != nil {
			return nil, err
		}
		rules := make([]autoselect.CostRule, len(load.Costs))
		for i, c := range load.Costs {
			rules[i] = autoselect.CostRule(c)
		}
		costs, err := autoselect.ResolveCosts(originals, rules)
		if err != nil {
			return nil, err
		}
		p.costs = costs
	}
	if o := opts.Observer; o != nil {
		p.observer = autoselect.ObserverConfig{Destination: o.Destination, Interval: o.Interval.Build(), Timeout: o.Timeout.Build(),
			Parallelism: o.Parallelism, EnableConcurrency: o.EnableConcurrency, Sampling: o.Sampling, HTTPMethod: o.HTTPMethod, Connectivity: o.Connectivity}
		switch o.Type {
		case "observatory":
			p.observer.Mode = autoselect.Observatory
		case "burstObservatory":
			if o.EnableConcurrency {
				return nil, errors.New("enable_concurrency applies only to observatory")
			}
			p.observer.Mode = autoselect.BurstObservatory
		default:
			return nil, errors.New("unknown auto_select observer type")
		}
		p.control = o.ConnectivityOutbound
		if p.control == tag || (strings.TrimSpace(o.Connectivity) == "") != (p.control == "") {
			return nil, errors.New("invalid auto_select connectivity outbound")
		}
		if p.control != "" && !runtimeTags[p.control] {
			p.dependencies = append(p.dependencies, p.control)
		}
	}
	return p, nil
}

// Bind once at StartStateStart. Keep the resolved proxies, never a lookup
// through Default(), fallback or a mutable nested selector.
type autoSelectMembers struct {
	members      []autoselect.Member
	byTag        map[string]adapter.Outbound
	dependencies map[string]adapter.Outbound
	tcp, udp     []string
	observer     autoselect.ObserverConfig
}

func (p *autoSelectPlan) bind(manager adapter.OutboundManager, self string) (*autoSelectMembers, error) {
	if manager == nil {
		return nil, errors.New("missing auto_select outbound manager")
	}
	checked := make(map[string]adapter.Outbound)
	visiting := map[string]bool{self: true}
	var visit func(string) error
	visit = func(tag string) error {
		if visiting[tag] {
			return fmt.Errorf("cyclic auto_select dependency %q", tag)
		}
		if _, ok := checked[tag]; ok {
			return nil
		}
		out, ok := manager.Outbound(tag)
		if !ok || !autoselect.IsProxy(out) || out.Tag() != tag {
			return fmt.Errorf("missing or unsafe auto_select dependency %q", tag)
		}
		if _, group := out.(adapter.OutboundGroup); group {
			return fmt.Errorf("nested group %q cannot be a proxy member", tag)
		}
		visiting[tag] = true
		for _, dep := range out.Dependencies() {
			if err := visit(dep); err != nil {
				return err
			}
		}
		delete(visiting, tag)
		checked[tag] = out
		return nil
	}
	for _, tag := range p.dependencies {
		if err := visit(tag); err != nil {
			return nil, err
		}
	}
	b := &autoSelectMembers{dependencies: checked, byTag: make(map[string]adapter.Outbound), observer: p.observer}
	for _, m := range p.members {
		out := checked[m.Outbound]
		tcp := slices.Contains(out.Network(), N.NetworkTCP)
		udp := slices.Contains(out.Network(), N.NetworkUDP)
		if !tcp && !udp {
			return nil, fmt.Errorf("auto_select member %q supports neither TCP nor UDP", m.Outbound)
		}
		if tcp {
			b.tcp = append(b.tcp, m.Tag)
		}
		if udp {
			b.udp = append(b.udp, m.Tag)
		}
		b.byTag[m.Tag] = out
		b.members = append(b.members, autoselect.Member{Tag: m.Tag, Outbound: out})
	}
	if b.observer.Mode != 0 {
		b.observer.ConnectivityOutbound = checked[p.control]
		if err := autoselect.ValidateObserver(b.observer, b.members); err != nil {
			return nil, err
		}
	}
	return b, nil
}
