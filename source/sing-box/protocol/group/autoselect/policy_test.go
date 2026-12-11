package autoselect

import (
	"math"
	"reflect"
	"testing"
	"time"
)

func TestSummarySingleAndMultiple(t *testing.T) {
	now := time.Now()
	samples := []Sample{{At: now, RTT: 100 * time.Millisecond}, {At: now, RTT: 300 * time.Millisecond}, {At: now, Failed: true}}
	single, err := Summarize("a", samples[:1], now, time.Hour, 1)
	if err != nil || single.Average != 100*time.Millisecond || single.Deviation != 50*time.Millisecond {
		t.Fatalf("single: %+v %v", single, err)
	}
	multiple, err := Summarize("a", samples, now, time.Hour, 3)
	if err != nil || multiple.All != 3 || multiple.Failed != 1 ||
		multiple.Average != 200*time.Millisecond || multiple.Deviation != 100*time.Millisecond {
		t.Fatalf("multiple: %+v %v", multiple, err)
	}
}

func TestSummaryExpiredCapacityAndFailure(t *testing.T) {
	now := time.Now()
	samples := []Sample{
		{At: now, RTT: time.Millisecond},
		{At: now.Add(-2 * time.Hour), RTT: time.Millisecond},
		{At: now.Add(time.Second), RTT: time.Millisecond},
		{At: now, Failed: true},
	}
	o, err := Summarize("a", samples, now, time.Hour, 3)
	if err != nil || o.All != 1 || o.Failed != 1 || o.Average != 0 {
		t.Fatalf("summary: %+v %v", o, err)
	}
	if LeastPing([]string{"a"}, []Observation{o}) != "" {
		t.Fatal("all failed candidate admitted")
	}
}

func observation(tag string, mean, deviation int, all, failed int) Observation {
	return Observation{Tag: tag, All: all, Failed: failed,
		Average: time.Duration(mean) * time.Millisecond, Deviation: time.Duration(deviation) * time.Millisecond}
}

func TestLeastLoadHappShapeBaselineIsPoolNotSingle(t *testing.T) {
	var tags []string
	var reports []Observation
	for i := 0; i < 14; i++ {
		tag := string(rune('a' + i))
		tags = append(tags, tag)
		reports = append(reports, observation(tag, 100+i*10, 50+i*5, 1, 0))
	}
	tags = append(tags, "missing", "slow", "dead")
	reports = append(reports, observation("slow", 3000, 1500, 1, 0),
		observation("dead", 10, 5, 1, 1), observation("direct", 1, 0, 1, 0))
	pool, err := LeastLoadPool(tags, reports, Policy{Expected: 1, MaxRTT: 3 * time.Second,
		Baselines: []time.Duration{3 * time.Second}, Tolerance: 1}, nil)
	if err != nil || !reflect.DeepEqual(pool, tags[:14]) {
		t.Fatalf("pool: %v %v", pool, err)
	}
}

func TestLeastLoadDiffersFromLeastPingAndCosts(t *testing.T) {
	tags := []string{"fast", "stable"}
	reports := []Observation{observation("fast", 50, 40, 3, 0), observation("stable", 80, 10, 3, 0)}
	if LeastPing(tags, reports) != "fast" {
		t.Fatal("least ping did not select lowest RTT")
	}
	pool, err := LeastLoadPool(tags, reports, Policy{Expected: 1}, nil)
	if err != nil || !reflect.DeepEqual(pool, []string{"stable"}) {
		t.Fatalf("pool: %v %v", pool, err)
	}
	pool, err = LeastLoadPool(tags, reports, Policy{Expected: 1}, map[string]float64{"stable": 100})
	if err != nil || !reflect.DeepEqual(pool, []string{"fast"}) {
		t.Fatalf("weighted pool: %v %v", pool, err)
	}
}

func TestLeastLoadBaselineAndTolerance(t *testing.T) {
	tags := []string{"a", "b", "c"}
	reports := []Observation{observation("a", 50, 10, 4, 2), observation("b", 80, 20, 4, 1), observation("c", 90, 30, 4, 0)}
	cases := []struct {
		policy Policy
		want   []string
	}{
		{Policy{Expected: 1, Tolerance: .25}, []string{"b"}},
		{Policy{Expected: 2, Baselines: []time.Duration{15 * time.Millisecond, 25 * time.Millisecond}}, []string{"a", "b"}},
		{Policy{Expected: 2, Baselines: []time.Duration{5 * time.Millisecond}}, []string{"a", "b"}},
		{Policy{Baselines: []time.Duration{10 * time.Millisecond}}, []string{}},
		{Policy{Expected: 5}, []string{"a", "b", "c"}},
	}
	for _, tc := range cases {
		got, err := LeastLoadPool(tags, reports, tc.policy, nil)
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("policy %+v: got %v want %v err %v", tc.policy, got, tc.want, err)
		}
	}
}

func TestNoUnobservedFallbackOrAmbiguousReport(t *testing.T) {
	reports := []Observation{observation("a", 50, 25, 1, 0), observation("a", 10, 5, 1, 0), observation("direct", 1, 0, 1, 0)}
	if LeastPing([]string{"a", "b"}, reports) != "" {
		t.Fatal("unexpected fallback")
	}
	got, err := LeastLoadPool([]string{"a", "b"}, reports, Policy{Expected: 1}, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("unexpected pool %v %v", got, err)
	}
}

func TestInvalidPolicyAndCostRejected(t *testing.T) {
	for _, p := range []Policy{{Expected: -1}, {Tolerance: math.NaN()}, {Baselines: []time.Duration{0}}} {
		if p.Validate() == nil {
			t.Fatalf("accepted %+v", p)
		}
	}
	_, err := LeastLoadPool([]string{"a"}, []Observation{observation("a", 50, 25, 1, 0)}, Policy{}, map[string]float64{"a": -1})
	if err == nil {
		t.Fatal("negative cost accepted")
	}
}

func TestLeastPingUsesFirstMinimumInWholeMilliseconds(t *testing.T) {
	reports := []Observation{observation("z", 5, 2, 1, 0), observation("a", 5, 2, 1, 0)}
	reports[0].Average += 900 * time.Microsecond
	if got := LeastPing([]string{"a", "z"}, reports); got != "z" {
		t.Fatalf("same Delay in milliseconds: got %q", got)
	}
}

func TestSummaryIntegerAverageAtCapacity(t *testing.T) {
	now := time.Now()
	samples := make([]Sample, MaxSamples)
	const delay = 23*time.Hour + time.Nanosecond
	for i := range samples {
		samples[i] = Sample{At: now, RTT: delay}
	}
	o, err := Summarize("a", samples, now, time.Hour, len(samples))
	if err != nil || o.Average != delay || o.Deviation != 0 {
		t.Fatalf("constant RTT: %+v %v", o, err)
	}
}

func TestLeastLoadToleranceWirePrecision(t *testing.T) {
	// Xray stores 0.7 in a protobuf float, just below 7/10.
	pool, err := LeastLoadPool([]string{"a"}, []Observation{observation("a", 10, 5, 10, 7)}, Policy{Tolerance: 0.7}, nil)
	if err != nil || len(pool) != 0 {
		t.Fatalf("tolerance: %v %v", pool, err)
	}
}
