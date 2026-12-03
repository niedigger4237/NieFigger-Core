package wireguard

import (
	"context"
	"testing"
)

func TestNFPatchZZUnderlayHintInterfaceIdentity(t *testing.T) {
	wifi:=nfRootBindNetwork{name:"wlan0",index:23}
	mobile:=nfRootBindNetwork{name:"rmnet_data1",index:24}
	if !nfSameInterfaceMatches("wlan0",wifi,wifi) { t.Fatal("matching native identity rejected") }
	for _,v:=range []struct{name string; current,bound nfRootBindNetwork}{
		{"",wifi,wifi},{"rmnet_data1",wifi,wifi},{"wlan0",wifi,mobile},
		{"wlan0",nfRootBindNetwork{name:"wlan0",index:24},wifi},
		{"wlan0",nfRootBindNetwork{name:"wlan0"},nfRootBindNetwork{name:"wlan0"}},
	}{
		if nfSameInterfaceMatches(v.name,v.current,v.bound) {t.Fatal("invalid hint admitted",v)}
	}
}

func TestNFPatchZZUnderlayHintInactiveAndBusy(t *testing.T) {
	w:=&Endpoint{ctx:context.Background(),nfRootRebind:true}
	w.NotifyAndroidSameInterface("wlan0")
	w.started.Store(true)
	w.bindAccess.Lock()
	w.NotifyAndroidSameInterface("wlan0")
	w.bindAccess.Unlock()
	w.nfRootDirty=true
	w.NotifyAndroidSameInterface("wlan0")
	w.nfRootDirty=false
	w.NotifyAndroidSameInterface("wlan0") // no transport: safe no-op
}
