package wireguard

import "testing"

func TestNFPatchZZRecoveryActivationPolicy(t *testing.T) {
	for _,tc:=range []struct{peers int; disabled,root,vpn,binder,want bool}{
		{1,false,true,false,false,true},
		{1,false,false,true,true,true},
		{1,false,false,true,false,false},
		{1,false,false,false,true,false},
		{2,false,true,false,false,false},
		{0,false,true,false,false,false},
		{1,true,true,false,false,false},
	}{
		if got:=nfHandshakeRecoveryPolicy(tc.peers,tc.disabled,tc.root,tc.vpn,tc.binder);got!=tc.want {t.Fatal(tc,got)}
	}
}
