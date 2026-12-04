package manageddns

import "testing"

func TestNFPhysicalContextObserverFrame(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc"
	const frame = `{"version":3,"generation":1,"servers":[],"network":{"handle":1234,"interface":"wlan0","dns_servers":["192.0.2.53"],"private_dns_active":true,"private_dns_name":"dns.example.test"}}`
	snapshot, err := decodeSnapshot([]byte(frame))
	if err != nil {
		t.Fatal(err)
	}
	var state physicalContextState
	state.publish(snapshot, boot)
	first := state.snapshot()
	if first.Fingerprint == "" || len(snapshot.Servers) != 0 {
		t.Fatal("identity must not enable blocked plaintext DNS")
	}
	state.clear()
	if now := state.snapshot(); now.Fingerprint != "" || now.Generation <= first.Generation {
		t.Fatal("old context survived clear")
	}
	state.publish(snapshot, boot)
	if now := state.snapshot(); now.Fingerprint != first.Fingerprint || now.Generation <= first.Generation {
		t.Fatal("same network failed to reproduce digest with a new epoch")
	}
	legacy, err := decodeSnapshot([]byte(`{"version":2,"generation":2,"servers":["192.0.2.53:53"]}`))
	if err != nil {
		t.Fatal(err)
	}
	state.publish(legacy, boot)
	if state.snapshot().Fingerprint != "" || len(legacy.Servers) != 1 {
		t.Fatal("legacy frame must retain DNS but not authorize disk identity")
	}
	state.publish(snapshot, "")
	if state.snapshot().Fingerprint != "" {
		t.Fatal("missing boot ID was admitted")
	}
}

func TestNFPhysicalContextIncompleteAndStrictFrames(t *testing.T) {
	const boot = "12345678-1234-1234-1234-123456789abc"
	for _, frame := range []string{
		`{"version":3,"generation":1,"servers":[],"network":null}`,
		`{"version":3,"generation":1,"servers":[],"network":{"handle":123,"interface":"wlan0","dns_servers":["192.0.2.53"],"private_dns_name":""}}`,
	} {
		snapshot, err := decodeSnapshot([]byte(frame))
		if err != nil {
			t.Fatal(err)
		}
		var state physicalContextState
		state.publish(snapshot, boot)
		if state.snapshot().Fingerprint != "" {
			t.Fatal("incomplete identity admitted")
		}
	}
	for _, frame := range []string{
		`{"version":3,"generation":1,"servers":[],"network":{"handle":123,"unknown":true}}`,
		`{"version":2,"generation":1,"servers":[],"network":{"handle":123}}`,
	} {
		if _, err := decodeSnapshot([]byte(frame)); err == nil {
			t.Fatal("accepted unsupported network frame")
		}
	}
}
