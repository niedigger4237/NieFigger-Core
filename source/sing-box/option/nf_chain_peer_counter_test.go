package option

import (
	"encoding/json"
	"testing"
)

func TestNFPatchZZPeerReaderOption(t *testing.T) {
	var options WireGuardEndpointOptions
	if err:=json.Unmarshal([]byte("{\"nf_chain_peer_counter\":\"wg-peer:first\"}"),&options);err!=nil||options.NFChainPeerCounter!="wg-peer:first" { t.Fatal(err,options.NFChainPeerCounter) }
}
