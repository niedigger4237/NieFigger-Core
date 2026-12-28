package cachefile

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
)

func TestNFDesktopEvictionAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), nfWindowsDNSCacheDir, "cache.db")
	tag := "resolver\x02nf-windows-v1:" + strings.Repeat("5", 64)
	open := func() (*CacheFile, *adapter.Scope) {
		f := nfWindowsOptionalCache(t, path, "desktop-v1")
		f.DesktopLimit = 2
		scope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
		t.Cleanup(func() { _ = scope.Close() })
		if err := f.Start(adapter.StartStateInitialize, scope); err != nil || !f.StoreDNS() || f.database() == nil {
			t.Fatal("storage unavailable", err)
		}
		return f, scope
	}
	f, s := open()
	for i, key := range []string{"a.test.", "b.test.", "c.test."} {
		if e := f.SaveDNSCache(tag, key, 1, []byte{byte(i + 1)}, time.Now().Add(time.Duration(i+1)*time.Minute)); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	f, _ = open()
	if _, _, ok := f.LoadDNSCache(tag, "a.test.", 1); ok {
		t.Fatal("capacity")
	}
	if _, _, ok := f.LoadDNSCache(tag, "c.test.", 1); !ok {
		t.Fatal("restart")
	}
	if e := f.ClearDNSCache(); e != nil {
		t.Fatal(e)
	}
	if _, _, ok := f.LoadDNSCache(tag, "c.test.", 1); ok {
		t.Fatal("clear")
	}
}
