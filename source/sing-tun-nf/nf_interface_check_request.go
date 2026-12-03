//go:build linux || windows || darwin

package tun

import "time"

// RequestNieFiggerInterfaceCheck joins the existing event scheduler.
// It never waits for a scan or invokes interface callbacks inline.
// False means the monitor is closed or the work is already coalesced.
func (m *defaultInterfaceMonitor) RequestNieFiggerInterfaceCheck() bool {
	return m.checkSchedule.schedule(time.Second, m.postCheckUpdate, time.AfterFunc)
}
