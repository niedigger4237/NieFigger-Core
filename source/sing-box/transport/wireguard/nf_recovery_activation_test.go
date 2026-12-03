package wireguard

import "testing"

func TestNFPatchZZRecoveryActivationNativeOnly(t *testing.T) {
	e:=&Endpoint{options:EndpointOptions{NFHandshakeDetection:true,NFHandshakeRecovery:true,Peers:[]PeerOptions{{}}}}
	if !e.nfRecoveryEnabled(true)||e.nfRecoveryEnabled(false) {t.Fatal("native bind gate")}
	e.options.DisablePauses=true
	if e.nfRecoveryEnabled(true) {t.Fatal("disable pauses gate")}
	e.options.DisablePauses=false
	e.options.Peers=append(e.options.Peers,PeerOptions{})
	if e.nfRecoveryEnabled(true) {t.Fatal("multi-peer recovery")}
	e.options.Peers=e.options.Peers[:1]
	e.options.NFHandshakeRecovery=false
	if e.nfRecoveryEnabled(true) {t.Fatal("diagnostic-only recovery")}
}
