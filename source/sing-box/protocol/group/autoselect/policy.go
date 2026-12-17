// Package autoselect implements outbound observation and Xray-compatible
// selection policies for NF Core.
package autoselect

import (
	"errors"
	"math"
	"math/rand/v2"
	"sort"
	"time"
)

const MaxSamples = 1024

// Sample is one completed probe. Failed probes have no usable RTT.
type Sample struct {
	At     time.Time
	RTT    time.Duration
	Failed bool
}

// Observation contains only valid samples in the current observation window.
type Observation struct {
	Tag                string
	All, Failed        int
	Average, Deviation time.Duration
}

// Summarize keeps the newest capacity samples, excluding stale and future
// results. With one successful sample, deviation is half its RTT, matching
// the Xray burst observer's single-sample estimate.
func Summarize(tag string, samples []Sample, now time.Time, validity time.Duration, capacity int) (Observation, error) {
	result := Observation{Tag: tag}
	if capacity < 1 || capacity > MaxSamples || validity <= 0 {
		return result, errors.New("invalid observation window")
	}
	if len(samples) > capacity {
		samples = samples[len(samples)-capacity:]
	}
	// MaxSamples * 24h fits in a duration. Preserve integer nanoseconds.
	var sum time.Duration
	valid := make([]time.Duration, 0, len(samples))
	for _, sample := range samples {
		age := now.Sub(sample.At)
		if sample.At.IsZero() || age < 0 || age > validity {
			continue
		}
		if sample.Failed {
			result.All++
			result.Failed++
			continue
		}
		if sample.RTT <= 0 || sample.RTT > 24*time.Hour {
			return Observation{}, errors.New("invalid probe RTT")
		}
		result.All++
		sum += sample.RTT
		valid = append(valid, sample.RTT)
	}
	if len(valid) == 0 {
		return result, nil
	}
	result.Average = sum / time.Duration(len(valid))
	if len(valid) == 1 {
		result.Deviation = result.Average / 2
		return result, nil
	}
	var squared float64
	for _, rtt := range valid {
		delta := float64(rtt - result.Average)
		squared += delta * delta
	}
	result.Deviation = time.Duration(math.Sqrt(squared / float64(len(valid))))
	return result, nil
}

type Policy struct {
	Expected  int
	MaxRTT    time.Duration
	Baselines []time.Duration
	Tolerance float64
}

// Validate rejects malformed policy rather than silently modifying it.
func (p Policy) Validate() error {
	if p.Expected < 0 || p.Expected > MaxSamples || p.MaxRTT < 0 ||
		math.IsNaN(p.Tolerance) || math.IsInf(p.Tolerance, 0) || p.Tolerance < 0 || p.Tolerance > 1 ||
		len(p.Baselines) > MaxSamples {
		return errors.New("invalid least-load policy")
	}
	for _, baseline := range p.Baselines {
		if baseline <= 0 {
			return errors.New("invalid least-load baseline")
		}
	}
	return nil
}

func eligible(o Observation) bool {
	return o.Tag != "" && o.All > 0 && o.All <= MaxSamples &&
		o.Failed >= 0 && o.Failed < o.All && o.Average > 0 &&
		o.Average <= 24*time.Hour && o.Deviation >= 0 && o.Deviation <= 24*time.Hour
}

// candidateObservations also excludes duplicate reports: ambiguous state is
// not evidence of a healthy member. The caller supplies network-capable tags.
func candidateObservations(candidates []string, observations []Observation) []Observation {
	allowed := make(map[string]bool, len(candidates))
	for _, tag := range candidates {
		allowed[tag] = true
	}
	counts := make(map[string]int, len(observations))
	for _, o := range observations {
		counts[o.Tag]++
	}
	result := make([]Observation, 0, len(candidates))
	for _, o := range observations {
		if allowed[o.Tag] && counts[o.Tag] == 1 && eligible(o) {
			result = append(result, o)
		}
	}
	return result
}

// LeastPing keeps the first minimum Delay in whole milliseconds, like Xray.
// Empty means fail closed; no direct or untested fallback is implied.
func LeastPing(candidates []string, observations []Observation) string {
	var best Observation
	for _, o := range candidateObservations(candidates, observations) {
		if best.Tag == "" || o.Average.Milliseconds() < best.Average.Milliseconds() {
			best = o
		}
	}
	return best.Tag
}

// LeastLoad chooses uniformly from the qualifying pool on each call.
// An empty tag means no route. Never apply the provider's fallback implicitly.
func LeastLoad(candidates []string, observations []Observation, p Policy, costs map[string]float64) (string, error) {
	pool, err := LeastLoadPool(candidates, observations, p, costs)
	if err != nil {
		return "", err
	}
	return PickRandom(pool), nil
}

// PickRandom draws uniformly from an already filtered candidate pool.
func PickRandom(pool []string) string {
	if len(pool) == 0 {
		return ""
	}
	return pool[rand.IntN(len(pool))]
}

// LeastLoadPool ranks the pool using costs resolved against provider tags.
// Absent costs have weight one.
func LeastLoadPool(candidates []string, observations []Observation, p Policy, costs map[string]float64) ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	type ranked struct {
		Observation
		score time.Duration
	}
	// StrategyLeastLoadConfig stores tolerance as a protobuf float.
	tolerance := float64(float32(p.Tolerance))
	var nodes []ranked
	for _, o := range candidateObservations(candidates, observations) {
		// Xray's Delay is expressed in whole milliseconds. Preserve its
		// strict boundary when evaluating the configured maxRTT.
		if p.MaxRTT > 0 && o.Average.Milliseconds() >= p.MaxRTT.Milliseconds() {
			continue
		}
		if tolerance > 0 && float64(o.Failed)/float64(o.All) > tolerance {
			continue
		}
		weight := 1.0
		if configured, ok := costs[o.Tag]; ok {
			weight = configured
		}
		score := float64(o.Deviation) * math.Sqrt(weight)
		if weight < 0 || math.IsNaN(score) || math.IsInf(score, 0) || score >= float64(math.MaxInt64) {
			return nil, errors.New("invalid least-load cost")
		}
		nodes = append(nodes, ranked{o, time.Duration(score)})
	}
	sort.Slice(nodes, func(i, j int) bool {
		a, b := nodes[i], nodes[j]
		switch {
		case a.score != b.score:
			return a.score < b.score
		case a.Average != b.Average:
			return a.Average < b.Average
		case a.Failed != b.Failed:
			return a.Failed < b.Failed
		case a.All != b.All:
			return a.All > b.All
		default:
			return a.Tag < b.Tag
		}
	})
	expected := p.Expected
	if expected < 1 {
		expected = 1
	}
	count := 0
	switch {
	case len(nodes) <= p.Expected:
		count = len(nodes)
	case len(p.Baselines) == 0:
		count = min(expected, len(nodes))
	default:
		for _, baseline := range p.Baselines {
			for count < len(nodes) && nodes[count].score < baseline {
				count++
			}
			if count >= expected {
				break
			}
		}
		if p.Expected > 0 && count < expected {
			count = min(expected, len(nodes))
		}
	}
	result := make([]string, count)
	for i := range result {
		result[i] = nodes[i].Tag
	}
	return result, nil
}
