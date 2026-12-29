package masque

import (
	"testing"
	"time"
)

func TestNFMasqueWindowsCounter(t *testing.T) {
	if tickRate <= 0 {
		t.Fatal("missing Windows performance counter")
	}
	a := setupNow()
	b := a
	b.tick += tickRate * 60 * 60 * 24 * 14
	if b.Sub(a) != 14*24*time.Hour {
		t.Fatal("long interval overflow")
	}
	b = a
	if b.Sub(a) != 0 {
		t.Fatal("invented duration")
	}
	b.tick = 0
	b.wall = a.wall.Add(7 * time.Millisecond)
	if b.Sub(a) != 7*time.Millisecond {
		t.Fatal("clock fallback")
	}
}
