package device

import (
	"testing"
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
