package group

import (
	"errors"
	"slices"

	"github.com/sagernet/sing-box/option"
)

func validateWeights(opts option.AutoSelectOutboundOptions, tags map[string]bool) (map[string]int64, error) {
	if opts.Strategy != weightedRandom && opts.Strategy != weightedRoundRobin {
		if opts.Weights != nil {
			return nil, errors.New("weights require a weighted strategy")
		}
		return nil, nil
	}
	if len(opts.Weights) == 0 || len(opts.Weights) > len(tags) {
		return nil, errors.New("invalid auto_select weights count")
	}
	w := make(map[string]int64, len(tags))
	total := int64(len(tags) - len(opts.Weights))
	for _, e := range opts.Weights {
		if !tags[e.Tag] || w[e.Tag] != 0 || e.Weight < 1 || e.Weight > 1_000_000 || e.Weight > 1_000_000_000-total {
			return nil, errors.New("invalid auto_select weight or reference")
		}
		w[e.Tag] = e.Weight
		total += e.Weight
	}
	for tag := range tags {
		if w[tag] == 0 {
			w[tag] = 1
		}
	}
	return w, nil
}

// One generation per ordered network pool. All accesses under rotation
// inside mu.RLock, or exclusively under mu on interface changes.
type smoothRotation struct {
	pool   []string
	credit []int64
}

func (r *smoothRotation) pick(pool []string, w map[string]int64) int {
	if !slices.Equal(pool, r.pool) {
		r.pool = slices.Clone(pool)
		r.credit = make([]int64, len(pool))
	}
	var total int64
	best := 0
	for i, tag := range pool {
		total += w[tag]
		r.credit[i] += w[tag]
		if r.credit[i] > r.credit[best] {
			best = i
		}
	}
	// Credits sum to zero. The largest pre-debit credit is positive,
	// hence each credit stays above -total and below len(pool)*total.
	r.credit[best] -= total
	return best
}

func pickWeighted(pool []string, w map[string]int64, draw func(int64) int64) int {
	var total int64
	for _, tag := range pool {
		total += w[tag]
	}
	n := draw(total)
	for i, tag := range pool {
		n -= w[tag]
		if n < 0 {
			return i
		}
	}
	panic("weighted draw outside interval")
}
