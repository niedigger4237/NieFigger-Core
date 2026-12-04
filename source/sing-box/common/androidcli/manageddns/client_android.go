// Adapted from Asterisk4Magisk/AndroidLibBoxLite commit 30ad55d3bfd314cc9eb1f90aa3c6e6394ed64f24.
// SPDX-License-Identifier: LGPL-3.0-or-later
//go:build android && cgo && nf_root_android_dns

package manageddns

import (
	"bufio"
	_ "embed"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/dns/transport/local/systemconfig"
)

// Generated in staging by javac/D8, never packaged as an app class.
//
//go:embed helper.dex
var helperDex []byte

var channelFailed atomic.Bool

// ExitCode reports the status for a core that shut down after losing its helper.
func ExitCode() int {
	if channelFailed.Load() {
		return 70
	}
	return 0
}

// decodeSnapshot already normalized and validated every endpoint.
func update(snapshot dnsSnapshot, bootID string, managed bool) {
	physicalContext.clear()
	servers := snapshot.Servers
	endpoints := make([]netip.AddrPort, 0, len(servers))
	for _, server := range servers {
		endpoints = append(endpoints, netip.MustParseAddrPort(server))
	}
	if managed {
		systemconfig.SetManagedServers(endpoints)
	}
	physicalContext.publish(snapshot, bootID)
}

// Start is called only for a running CLI service, never JNI or CLI tool commands.
func Start(home string, enabled bool) (func(), error) {
	return StartWithContext(home, enabled, false)
}

func StartWithContext(home string, managed, observe bool) (func(), error) {
	if !managed && !observe { return func() {}, nil }
	if os.Geteuid() != 0 { return nil, fmt.Errorf("managed system DNS requires root") }
	channelFailed.Store(false)
	physicalContext.clear()
	if managed { systemconfig.SetManagedServers(nil) }
	bootIDBytes, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	bootID := string(bootIDBytes)
	path, err := ensureHelper(home, helperDex)
	if err != nil {
		return nil, fmt.Errorf("system DNS helper file: %w", err)
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("system DNS socketpair: %w", err)
	}
	parent := os.NewFile(uintptr(pair[0]), "system-dns-parent")
	child := os.NewFile(uintptr(pair[1]), "system-dns-child")
	defer child.Close()
	// FileConn duplicates the parent endpoint with CLOEXEC for Go's poller.
	connection, err := net.FileConn(parent)
	_ = parent.Close()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("/system/bin/app_process", "-Djava.class.path="+path, "/",
		"--nice-name=libbox-system-dns", "libbox.systemdns.SystemDnsHelper", "3")
	// The same socket supplies stdin's lifeline and fd 3's outgoing snapshots.
	// Only ExtraFiles/stdio duplicates survive exec; parent fds stay CLOEXEC.
	cmd.Stdin = child
	cmd.ExtraFiles = []*os.File{child}
	// stdout only carries the standalone smoke test's readiness line.
	cmd.Stderr = os.Stderr
	// Keep helper signals separate from the core's graceful group shutdown.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	started, done := make(chan error, 1), make(chan error, 1)
	go func() {
		// Linux PDEATHSIG watches the creating thread. Pin that thread for the
		// entire child lifetime so Go cannot retire it while the core is alive.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := cmd.Start()
		started <- err
		if err == nil {
			done <- cmd.Wait()
		}
	}()
	if err = <-started; err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("start system DNS helper: %w", err)
	}
	_ = child.Close()
	_, _ = fmt.Fprintf(os.Stderr, "System DNS: helper started pid=%d\n", cmd.Process.Pid)
	var pump *snapshotPump
	var once sync.Once
	stop := func() {
		once.Do(func() {
			closeRead := func() { _ = connection.Close() }
			clear := func() { physicalContext.clear(); if managed { systemconfig.SetManagedServers(nil) } }
			if pump == nil {
				closeRead()
				clear()
			} else {
				pump.stop(closeRead, clear)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_, _ = fmt.Fprintln(os.Stderr, "System DNS: helper stop timeout; terminating")
				_ = cmd.Process.Kill()
				<-done
			}
			_, _ = fmt.Fprintln(os.Stderr, "System DNS: helper stopped")
		})
	}
	_ = connection.SetReadDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReaderSize(connection, MaxFrame)
	var previousGeneration uint64
	read := func() (dnsSnapshot, error) {
		frame, err := reader.ReadSlice('\n')
		if err != nil {
			return dnsSnapshot{}, err
		}
		snapshot, err := decodeSnapshot(frame)
		if err != nil { return dnsSnapshot{}, err }
		if snapshot.Generation <= previousGeneration {
			return dnsSnapshot{}, fmt.Errorf("non-increasing system DNS generation")
		}
		if previousGeneration == 0 {
			_ = connection.SetReadDeadline(time.Time{})
		}
		previousGeneration = snapshot.Generation
		return snapshot, nil
	}
	first := true
	pump, err = startDNSObserverPump(managed, read, func(next dnsSnapshot) {
		update(next, bootID, managed)
		if first {
			first = false
			_, _ = fmt.Fprintf(os.Stderr, "System DNS: initial snapshot accepted (%d endpoints)\n", len(next.Servers))
		} else {
			_, _ = fmt.Fprintf(os.Stderr, "System DNS: snapshot updated (%d endpoints, generation %d)\n", len(next.Servers), next.Generation)
		}
	}, func(err error) {
		physicalContext.clear()
		if !managed {
			_ = connection.Close()
			_, _ = fmt.Fprintln(os.Stderr, "ROOT persistent DNS observer lost; disk cache bypassed")
			return
		}
		systemconfig.SetManagedServers(nil)
		_, _ = fmt.Fprintf(os.Stderr, "system DNS channel failed: %v\n", err)
		// Shut down like an external SIGTERM so inbounds remove their
		// routes and redirect rules; force the status if that stalls.
		channelFailed.Store(true)
		_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
		time.AfterFunc(10*time.Second, func() { os.Exit(70) })
	})
	if err != nil {
		stop()
		return nil, fmt.Errorf("system DNS initial snapshot: %w", err)
	}
	return stop, nil
}
