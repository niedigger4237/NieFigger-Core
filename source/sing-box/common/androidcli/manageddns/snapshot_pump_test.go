package manageddns

import (
	"errors"
	"io"
	"reflect"
	"testing"
	"time"
)

func TestSnapshotPumpIgnoresFrameReleasedByStop(t *testing.T) {
	for _, readErr := range []error{nil, io.EOF} {
		release := make(chan struct{})
		entered := make(chan struct{})
		published, failures, cleared := 0, 0, 0
		p := startSnapshotPump([]string(nil), func() ([]string, error) {
			close(entered)
			<-release
			return []string{"192.0.2.1:53"}, readErr
		}, func([]string) { published++ }, func(error) { failures++ })
		<-entered
		p.stop(func() { close(release) }, func() { cleared++ })
		if published != 0 || failures != 0 || cleared != 1 {
			t.Fatalf("late frame or error escaped stop: %d %d %d", published, failures, cleared)
		}
	}
}

func TestSnapshotPumpPublishesChangesAndReportsUnexpectedFailure(t *testing.T) {
	initial := []string{"192.0.2.1:53"}
	next := []string{"192.0.2.2:53"}
	wantErr := errors.New("observer lost")
	frames := [][]string{initial, next, next, {}}
	var published [][]string
	var failure error
	i := 0
	p := startSnapshotPump(initial, func() ([]string, error) {
		if i == len(frames) {
			return nil, wantErr
		}
		frame := frames[i]
		i++
		return frame, nil
	}, func(servers []string) { published = append(published, servers) }, func(err error) { failure = err })
	<-p.done
	p.stop(func() {}, func() {})
	if !reflect.DeepEqual(published, [][]string{next, {}}) || failure != wantErr {
		t.Fatalf("unexpected updates or failure: %v %v", published, failure)
	}
}

func TestSnapshotPumpPublishesSameEndpointsWithNewGeneration(t *testing.T) {
	initial := dnsSnapshot{Generation: 1, Servers: []string{"192.0.2.1:53"}}
	next := dnsSnapshot{Generation: 3, Servers: initial.Servers}
	var published []dnsSnapshot
	i := 0
	p := startSnapshotPump(initial, func() (dnsSnapshot, error) {
		i++
		if i == 1 { return next, nil }
		return dnsSnapshot{}, io.EOF
	}, func(s dnsSnapshot) { published = append(published, s) }, func(error) {})
	<-p.done
	p.stop(func(){}, func(){})
	if !reflect.DeepEqual(published, []dnsSnapshot{next}) {
		t.Fatalf("network generation was not published: %v", published)
	}
}

func TestOptionalDNSObserverDoesNotWaitForInitialSnapshot(t *testing.T) {
	first := dnsSnapshot{Generation: 1, Servers: []string{"192.0.2.1:53"}}
	release, entered := make(chan struct{}), make(chan struct{})
	published := make(chan dnsSnapshot, 1)
	failure := make(chan error, 1)
	started := make(chan *snapshotPump, 1)
	go func() {
		i := 0
		p, err := startDNSObserverPump(false, func() (dnsSnapshot, error) {
			i++
			if i == 1 {
				close(entered)
				<-release
				return first, nil
			}
			return dnsSnapshot{}, io.EOF
		}, func(s dnsSnapshot) { published <- s }, func(err error) { failure <- err })
		if err != nil { started <- nil; return }
		started <- p
	}()
	<-entered
	var p *snapshotPump
	select {
	case p = <-started:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("optional observer blocked on first network snapshot")
	}
	if p == nil { close(release); t.Fatal("optional observer failed to start") }
	select {
	case <-published:
		close(release)
		t.Fatal("cache context published before initial snapshot")
	default:
	}
	close(release)
	<-p.done
	if got := <-published; !reflect.DeepEqual(got, first) { t.Fatalf("initial snapshot lost: %v", got) }
	if err := <-failure; err != io.EOF { t.Fatalf("unexpected observer failure: %v", err) }
}

func TestManagedDNSObserverStillRequiresInitialSnapshot(t *testing.T) {
	want := errors.New("initial snapshot unavailable")
	p, err := startDNSObserverPump(true, func() (dnsSnapshot, error) {
		return dnsSnapshot{}, want
	}, func(dnsSnapshot) { t.Fatal("failed initial snapshot was published") }, func(error) { t.Fatal("initial failure handled asynchronously") })
	if p != nil || err != want { t.Fatalf("managed DNS admitted without snapshot: %v %v", p, err) }
}

func TestOptionalDNSObserverStopBeforeInitialSnapshot(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	published, failed, cleared := 0, 0, 0
	p, err := startDNSObserverPump(false, func() (dnsSnapshot, error) {
		close(entered)
		<-release
		return dnsSnapshot{Generation: 1}, nil
	}, func(dnsSnapshot) { published++ }, func(error) { failed++ })
	if err != nil { t.Fatal(err) }
	<-entered
	p.stop(func() { close(release) }, func() { cleared++ })
	if published != 0 || failed != 0 || cleared != 1 {
		t.Fatalf("late startup escaped stop: %d %d %d", published, failed, cleared)
	}
}
