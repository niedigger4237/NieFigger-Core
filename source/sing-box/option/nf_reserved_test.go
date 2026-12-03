package option

import (
	"bytes"
	"testing"

	"github.com/sagernet/sing/common/json"
)

func TestNFPatch0022ReservedJSON(t *testing.T) {
	var config struct {
		Endpoints []WireGuardEndpointOptions `json:"endpoints"`
	}
	err := json.Unmarshal([]byte(`{"endpoints":[{"type":"wireguard","address":["10.0.0.2/32"],"peers":[{"address":"192.0.2.1","port":51820,"reserved":[1,2,255]}]}]}`), &config)
	if err != nil {
		t.Fatal(err)
	}
	if len(config.Endpoints) != 1 || len(config.Endpoints[0].Peers) != 1 ||
		!bytes.Equal(config.Endpoints[0].Peers[0].Reserved, []byte{1,2,255}) {
		t.Fatal("reserved array not preserved")
	}
	for _, invalid := range []string{`{"reserved":[1,2,256]}`, `{"reserved":[-1,2,3]}`} {
		var peer WireGuardPeer
		if err := json.Unmarshal([]byte(invalid), &peer); err == nil {
			t.Fatal("out of range reserved byte accepted")
		}
	}
}
