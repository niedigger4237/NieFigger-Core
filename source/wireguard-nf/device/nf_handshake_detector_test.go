package device

import (
	"testing"
	"sync"
	"time"
)

func TestNieFiggerHandshakeDetectorThreshold(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	for i := 1; i <= 6; i++ {
		_, _, report := d.observe(start.Add(time.Duration(i)*5*time.Second), true)
		if report != (i == 6) {
			t.Fatalf("retry %d report=%t", i, report)
		}
	}
	if _, _, report := d.observe(start.Add(35*time.Second), true); report {
		t.Fatal("duplicate report in the same silence episode")
	}
}

func TestNieFiggerHandshakeDetectorRetryRounds(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	for i := 1; i <= 15; i++ {
		now := start.Add(time.Duration(i)*2*time.Second)
		if i%6 == 0 {
			d.observe(now, false)
		}
		_, _, report := d.observe(now, true)
		if report != (i == 15) {
			t.Fatalf("retry %d report=%t", i, report)
		}
	}
}

func TestNieFiggerHandshakeDetectorReset(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	for i := 1; i <= 5; i++ {
		d.observe(start.Add(time.Duration(i)*5*time.Second), true)
	}
	d.reset()
	if _, _, report := d.observe(start.Add(30*time.Second), true); report {
		t.Fatal("authenticated receive or stop must clear old failures")
	}
}

func TestNieFiggerHandshakeDetectorIdleGap(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	for i := 1; i <= 5; i++ {
		d.observe(start.Add(time.Duration(i)*5*time.Second), true)
	}
	if _, _, report := d.observe(start.Add(5*time.Minute), true); report {
		t.Fatal("idle gap is not proof of ongoing handshake failure")
	}
}

func TestNieFiggerHandshakeDetectorBackoffAndEpoch(t *testing.T) {
	var d nfHandshakeDetector
	start := time.Now()
	d.observe(start, false)
	want := []int{30,90,210,450,750,1050}
	var got []int
	var epoch uint64
	for second := 5; second <= 1100; second += 5 {
		if _, _, candidate := d.observeCandidate(start.Add(time.Duration(second)*time.Second), true); candidate != 0 {
			got = append(got, second)
			if epoch != 0 && candidate != epoch { t.Fatal("unexpected epoch change") }
			epoch = candidate
		}
	}
	if len(got) != len(want) { t.Fatalf("reports = %v",got) }
	for i := range want { if got[i] != want[i] { t.Fatalf("reports = %v",got) } }
	if !d.isCandidate(epoch) { t.Fatal("missing candidate") }
	d.reset()
	if d.isCandidate(epoch) { t.Fatal("stale candidate") }
	start = start.Add(1200*time.Second)
	d.observe(start,false)
	var next uint64
	for i:=1;i<=6;i++ { _,_,next=d.observeCandidate(start.Add(time.Duration(i)*5*time.Second),true) }
	if next == 0 || next == epoch || d.isCandidate(epoch) || !d.isCandidate(next) { t.Fatal("invalid epoch") }
}

func TestNieFiggerHandshakeDetectorClockGap(t *testing.T) {
	start:=time.Now()
	if nfHandshakeGap(start.Add(60*time.Second),start) ||
		!nfHandshakeGap(start.Add(61*time.Second),start) ||
		!nfHandshakeGap(start.Add(-time.Second),start) { t.Fatal("gap classification") }
}

func TestNieFiggerHandshakeDetectorConcurrentReset(t *testing.T) {
	var d nfHandshakeDetector
	start:=time.Now()
	var wg sync.WaitGroup
	for i:=0;i<8;i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j:=0;j<100;j++ {
				_,_,epoch:=d.observeCandidate(start.Add(time.Duration(j)*time.Second),true)
				_ = d.isCandidate(epoch)
				d.reset()
			}
		}()
	}
	wg.Wait()
	d.reset()
	if d.active.Load() { t.Fatal("detector remains active") }
}
