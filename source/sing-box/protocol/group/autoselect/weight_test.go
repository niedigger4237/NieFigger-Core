package autoselect

import (
	"maps"
	"math"
	"strings"
	"testing"
	"time"
)

func TestResolveCostsFirstNonemptyMatch(t *testing.T) {
	tags := []string{"p-99-x2.5", "p-0", "p-3", "zz-12", "node-7", "other"}
	rules := []CostRule{
		{Match: "^", Regexp: true, Value: 101},
		{Match: `x\d+(\.\d+)?`, Regexp: true},
		{Match: "p-0"},
		{Match: "p-", Value: 0.7},
		{Match: "zz-"},
		{Match: "zz-12", Value: 8},
		{Match: "node-7", Value: -1},
	}
	got, err := ResolveCosts(tags, rules)
	want := map[string]float64{"p-99-x2.5": 2.5, "p-0": 0, "p-3": float64(float32(0.7)), "zz-12": 1, "node-7": 7}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("costs = %v, want %v, err = %v", got, want, err)
	}
}

func TestInvalidCostsFailClosed(t *testing.T) {
	for _, r := range []CostRule{
		{Match: "a", Value: float32(math.NaN())}, {Match: "a", Value: float32(math.Inf(1))},
		{Match: "[", Regexp: true}, {}, {Match: strings.Repeat("a", 4097)},
		{Match: `\d+`, Regexp: true},
	} {
		got, err := ResolveCosts([]string{"a", strings.Repeat("9", 400)}, []CostRule{{Match: "a", Value: 2}, r})
		if err == nil || got != nil {
			t.Fatalf("accepted invalid rule: %v", got)
		}
	}
}

func TestLeastLoadSelection(t *testing.T) {
	tags := []string{"a", "b", "c"}
	reports := []Observation{observation("a", 30, 10, 2, 0), observation("b", 40, 20, 2, 0), observation("c", 50, 30, 2, 0)}
	costs, err := ResolveCosts(tags, []CostRule{{Match: "a", Value: 16}})
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{Expected: 1, Baselines: []time.Duration{35 * time.Millisecond}}
	for range 64 {
		got, err := LeastLoad(tags, reports, p, costs)
		if err != nil || (got != "b" && got != "c") {
			t.Fatalf("out of pool: %q %v", got, err)
		}
	}
	if got, err := LeastLoad(tags, nil, p, costs); got != "" || err != nil {
		t.Fatalf("unexpected fallback: %q %v", got, err)
	}
	if got, err := LeastLoad(tags, reports, Policy{Expected: -1}, costs); got != "" || err == nil {
		t.Fatalf("invalid policy: %q %v", got, err)
	}
}
