package autoselect

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

type MonitorMode uint8

const (
	Observatory MonitorMode = iota + 1
	BurstObservatory

	maxParallelism = 32
	// Bound the combined history and pending schedule, including on mobile.
	maxWindowSamples = 65536
)

// Member binds an original provider tag to a resolved NF outbound. Runtime
// tags can differ from provider tags and must also be unique within the group.
type Member struct {
	Tag      string
	Outbound adapter.Outbound
}

type ObserverConfig struct {
	Mode              MonitorMode
	Destination       string
	Interval          time.Duration
	Timeout           time.Duration
	Parallelism       int
	EnableConcurrency bool // ordinary Observatory only

	// Burst-only settings. Never infer a direct connectivity route.
	Sampling             int
	HTTPMethod           string
	Connectivity         string
	ConnectivityOutbound adapter.Outbound
}

type observationPlan struct {
	ObserverConfig
	target, control *probeTarget
	validity        time.Duration
}

// IsProxy accepts only explicit proxy protocols supported by the staged
// importer. Groups and unknown wrappers can conceal a direct route.
func IsProxy(out adapter.Outbound) bool {
	// A typed nil pointer in an interface is not equal to nil.
	if out == nil || (reflect.ValueOf(out).Kind() == reflect.Pointer && reflect.ValueOf(out).IsNil()) {
		return false
	}
	if strings.TrimSpace(out.Tag()) == "" {
		return false
	}
	switch out.Type() {
	case C.TypeVLESS, C.TypeVMess, C.TypeTrojan, C.TypeShadowsocks, C.TypeSOCKS,
		C.TypeHTTP, C.TypeWireGuard, C.TypeHysteria, C.TypeHysteria2:
		return true
	}
	return false
}

func probeCapable(out adapter.Outbound) bool {
	return IsProxy(out) && slices.Contains(out.Network(), N.NetworkTCP)
}

// ValidateObserver checks a fully resolved plan without starting any probes.
func ValidateObserver(c ObserverConfig, members []Member) error {
	_, err := preparePlan(c, members)
	return err
}

func preparePlan(c ObserverConfig, members []Member) (*observationPlan, error) {
	if len(members) == 0 || len(members) > MaxSamples {
		return nil, errors.New("invalid observer member count")
	}
	tags := make(map[string]bool, len(members))
	outbounds := make(map[string]bool, len(members))
	for i, m := range members {
		if strings.TrimSpace(m.Tag) == "" || tags[m.Tag] || !probeCapable(m.Outbound) || outbounds[m.Outbound.Tag()] {
			return nil, fmt.Errorf("invalid or duplicate observation member %d", i)
		}
		tags[m.Tag] = true
		outbounds[m.Outbound.Tag()] = true
	}
	if c.Timeout < 0 || c.Timeout > 24*time.Hour || c.Interval < 0 ||
		c.Parallelism < 0 || c.Parallelism > maxParallelism {
		return nil, errors.New("invalid observation timeout, interval or parallelism")
	}
	if c.Timeout == 0 {
		c.Timeout = 5 * time.Second
	}
	if c.Parallelism == 0 {
		c.Parallelism = 8
	}
	c.Destination = strings.TrimSpace(c.Destination)
	c.Connectivity = strings.TrimSpace(c.Connectivity)
	c.HTTPMethod = strings.TrimSpace(c.HTTPMethod)

	var validity time.Duration
	switch c.Mode {
	case Observatory:
		if c.Sampling != 0 || c.HTTPMethod != "" || c.Connectivity != "" || c.ConnectivityOutbound != nil {
			return nil, errors.New("unexpected burst settings in Observatory")
		}
		if c.Destination == "" {
			c.Destination = "https://www.google.com/generate_204"
		}
		if c.Interval == 0 {
			c.Interval = 10 * time.Second
		}
		c.HTTPMethod = http.MethodGet
		c.Sampling = 1
		// Bound freshness by two worst-case sweeps. Sequential mode
		// sleeps between members, concurrent mode sleeps between sweeps.
		pauses := 1
		if !c.EnableConcurrency {
			c.Parallelism = 1
			pauses = len(members)
		}
		waves := (len(members) + c.Parallelism - 1) / c.Parallelism
		budget := time.Duration(waves) * c.Timeout
		if c.Interval > (math.MaxInt64/2-budget)/time.Duration(pauses) {
			return nil, errors.New("observation window overflow")
		}
		validity = 2 * (budget + time.Duration(pauses)*c.Interval)
	case BurstObservatory:
		if c.Destination == "" {
			c.Destination = "https://connectivitycheck.gstatic.com/generate_204"
		}
		if c.Interval == 0 {
			c.Interval = time.Minute
		}
		c.Interval = max(c.Interval, 10*time.Second)
		if c.HTTPMethod == "" {
			c.HTTPMethod = http.MethodHead
		}
		if c.Sampling == 0 {
			c.Sampling = 10
		}
		if c.Sampling < 1 || c.Sampling > MaxSamples || len(members)*c.Sampling > maxWindowSamples ||
			c.Interval > math.MaxInt64/2/time.Duration(c.Sampling) {
			return nil, errors.New("invalid burst observation window")
		}
		validity = 2 * c.Interval * time.Duration(c.Sampling)
		if (c.Connectivity == "") != (c.ConnectivityOutbound == nil) ||
			(c.Connectivity != "" && !probeCapable(c.ConnectivityOutbound)) {
			return nil, errors.New("connectivity requires an explicit proxy outbound and target")
		}
	default:
		return nil, errors.New("unknown observation mode")
	}

	target, err := newProbeTarget(c.Destination, c.HTTPMethod, c.Mode == BurstObservatory)
	if err != nil {
		return nil, err
	}
	plan := &observationPlan{ObserverConfig: c, target: target, validity: validity}
	if c.Connectivity != "" {
		plan.control, err = newProbeTarget(c.Connectivity, c.HTTPMethod, true)
		if err != nil {
			return nil, err
		}
	}
	return plan, nil
}
