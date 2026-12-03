package manageddns

import (
	"errors"
	"io"
	"reflect"
	"testing"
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
