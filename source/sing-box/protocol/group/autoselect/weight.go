package autoselect

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// CostRule is matched against the original provider tag, in declaration order.
type CostRule struct {
	Regexp bool    `json:"regexp,omitempty"`
	Match  string  `json:"match"`
	Value  float32 `json:"value,omitempty"`
}

var costNumber = regexp.MustCompile(`\d+(\.\d+)?`)

// ResolveCosts evaluates each pattern once at configuration time. Missing
// entries use the policy's unit weight. A malformed rule invalidates the plan,
// even if an earlier rule already matched all current members.
func ResolveCosts(tags []string, rules []CostRule) (map[string]float64, error) {
	if len(tags) > MaxSamples || len(rules) > MaxSamples {
		return nil, errors.New("too many least-load tags or cost rules")
	}
	costs := make(map[string]float64)
	for i, rule := range rules {
		value := float64(rule.Value)
		if len(rule.Match) > 4096 || rule.Match == "" || math.IsInf(value, 0) || math.IsNaN(value) {
			return nil, fmt.Errorf("invalid least-load cost rule %d", i)
		}
		var pattern *regexp.Regexp
		if rule.Regexp {
			var err error
			pattern, err = regexp.Compile(rule.Match)
			if err != nil {
				return nil, fmt.Errorf("invalid least-load regexp %d", i)
			}
		}
		for _, tag := range tags {
			if _, matched := costs[tag]; matched {
				continue
			}
			match := rule.Match
			if pattern != nil {
				match = pattern.FindString(tag)
				if match == "" {
					continue
				}
			} else if !strings.Contains(tag, match) {
				continue
			}

			// Xray infers non-positive weights from the matched text only.
			weight := value
			if weight <= 0 {
				weight = 1
				if number := costNumber.FindString(match); number != "" {
					var err error
					weight, err = strconv.ParseFloat(number, 64)
					if err != nil {
						return nil, fmt.Errorf("invalid inferred least-load cost at rule %d", i)
					}
				}
			}
			costs[tag] = weight
		}
	}
	return costs, nil
}
