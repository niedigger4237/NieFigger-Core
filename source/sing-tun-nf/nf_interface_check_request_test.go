package tun

import (
	"testing"
	"time"
)

func TestNieFiggerInterfaceCheckRequestCoalescesAndCloses(t *testing.T) {
	m:=&defaultInterfaceMonitor{}
	// Arm a harmless delayed callback to exercise the real request method
	// without privileged netlink or a real interface finder.
	if !m.checkSchedule.schedule(time.Hour,func(){},time.AfterFunc) { t.Fatal("first check") }
	if m.RequestNieFiggerInterfaceCheck() { t.Fatal("duplicate scan") }
	m.checkSchedule.close()
	if m.RequestNieFiggerInterfaceCheck() { t.Fatal("closed scan") }
}
