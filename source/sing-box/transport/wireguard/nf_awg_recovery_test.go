//go:build with_utls

package wireguard

import (
	M "github.com/sagernet/sing/common/metadata"
	"testing"
)

func TestNFAWGTrialAdmission(t *testing.T) {
	o := EndpointOptions{Peers: []PeerOptions{{Endpoint: M.ParseSocksaddr("192.0.2.1:2408")}}, Amnezia: &AmneziaOptions{IP: "quic", ID: "example.org", IB: "chrome", I2: "<r 4>"}}
	if f, err := nfTrialGenerator(o); err != nil || f != nil {
		t.Fatal("default enabled")
	}
	o.NFAWGAdaptiveRecovery = true
	f, err := nfTrialGenerator(o)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{1200, 1232} {
		b, err := f(i + 1)
		if err != nil || len(b) != want {
			t.Fatal("bad trial", i, err)
		}
	}
	if o.Amnezia.IB != "chrome" || o.Amnezia.I2 != "<r 4>" {
		t.Fatal("profile changed")
	}
	for _, mutate := range []func(*EndpointOptions){
		func(o *EndpointOptions) { o.System = true },
		func(o *EndpointOptions) { o.Transport = TransportProtonStealth },
		func(o *EndpointOptions) { o.DisablePauses = true },
		func(o *EndpointOptions) { o.Amnezia = nil },
		func(o *EndpointOptions) { o.Peers = nil },
		func(o *EndpointOptions) { o.Peers = []PeerOptions{{Endpoint: M.ParseSocksaddr("peer.example:2408")}} },
	} {
		copy := o
		mutate(&copy)
		if _, err := nfTrialGenerator(copy); err == nil {
			t.Fatal("unsafe trial")
		}
	}
}

func TestNFAWGOwnerRecoveryAdmission(t *testing.T) {
	e := &Endpoint{
		options: EndpointOptions{NFHasDetour: true, NFAWGAdaptiveRecovery: true, Peers: []PeerOptions{{}}},
		nfAWGTrialGenerator: func(int) ([]byte, error) { return nil, nil },
	}
	bind := &ClientBind{}
	if !e.nfOwnerAWGRecoveryEnabled(bind) || e.nfRecoveryEnabled(false) {
		t.Fatal("detour owner gate changed native recovery policy")
	}
	if e.nfOwnerAWGRecoveryEnabled(nil) || e.nfOwnerAWGRecoveryEnabled(&protonTCPBind{}) {
		t.Fatal("non-ClientBind admitted")
	}
	for _, mutate := range []func(*Endpoint){
		func(e *Endpoint) { e.options.NFHasDetour = false },
		func(e *Endpoint) { e.options.NFAWGAdaptiveRecovery = false },
		func(e *Endpoint) { e.options.DisablePauses = true },
		func(e *Endpoint) { e.options.Peers = append(e.options.Peers, PeerOptions{}) },
		func(e *Endpoint) { e.nfAWGTrialGenerator = nil },
	} {
		copy := &Endpoint{options: e.options, nfAWGTrialGenerator: e.nfAWGTrialGenerator}
		mutate(copy)
		if copy.nfOwnerAWGRecoveryEnabled(bind) {
			t.Fatal("unsafe owner trial admitted")
		}
	}
}
