// Adapted from Asterisk4Magisk/AndroidLibBoxLite commit 30ad55d3bfd314cc9eb1f90aa3c6e6394ed64f24.
// SPDX-License-Identifier: LGPL-3.0-or-later
package manageddns

import "testing"

func TestSnapshots(t *testing.T) {
	for _, frame := range []string{
		`{"version":2,"generation":1,"servers":[]}`,
		`{"version":2,"generation":1,"servers":["192.0.2.1:53","[2001:db8::1]:53","[fe80::1%wlan0]:53"]}`,
	} {
		if _, err := decodeSnapshot([]byte(frame)); err != nil {
			t.Fatalf("valid snapshot: %v", err)
		}
	}
	for _, frame := range []string{
		`{"version":1,"servers":[]}`, `{"version":2,"generation":0,"servers":[]}`, `{"version":2,"servers":[]}`, `{"version":1}`, `{"version":2,"generation":1,"servers":null}`,
		`{"version":2,"generation":1,"servers":["example.com:53"]}`, `{"version":2,"generation":1,"servers":["192.0.2.1:5353"]}`,
		`{"version":2,"generation":1,"servers":["127.0.0.1:53"]}`, `{"version":2,"generation":1,"servers":["[::]:53"]}`,
		`{"version":2,"generation":1,"servers":[]} {}`, `{"version":2,"generation":1,"servers":[],"query":"example.com"}`,
	} {
		if _, err := decodeSnapshot([]byte(frame)); err == nil {
			t.Fatalf("accepted invalid snapshot: %s", frame)
		}
	}
}
