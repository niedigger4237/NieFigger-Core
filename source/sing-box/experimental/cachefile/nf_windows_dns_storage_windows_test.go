package cachefile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func nfWindowsStorageSecurity(t *testing.T, extra string) *windows.SecurityAttributes {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:"+sid+"D:P(A;;FA;;;"+sid+")(A;;FA;;;SY)"+extra)
	if err != nil {
		t.Fatal(err)
	}
	return &windows.SecurityAttributes{
		Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
}

func nfWindowsStorageFixture(t *testing.T, extraDir, extraFile string, createFile bool) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), nfWindowsDNSCacheDir)
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.CreateDirectory(name, nfWindowsStorageSecurity(t, extraDir)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cache.db")
	if createFile {
		name, err := windows.UTF16PtrFromString(path)
		if err != nil {
			t.Fatal(err)
		}
		handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0,
			nfWindowsStorageSecurity(t, extraFile), windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := windows.CloseHandle(handle); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestNFWindowsDNSStorageNativeRestart(t *testing.T) {
	path := nfWindowsStorageFixture(t, "", "", true)
	db, err := nfOpenWindowsDNSDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cache := &CacheFile{DB: db, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
	expires := time.Now().Add(time.Hour).Truncate(time.Second)
	if err := cache.SaveDNSCache("fixture", "one.test.", 1, []byte{1,2,3}, expires); err != nil {
		t.Fatal(err)
	}
	if other, err := nfOpenWindowsDNSDatabase(path); err == nil {
		other.Close()
		t.Fatal("contended database admitted")
	}
	if err := cache.closeDatabase(); err != nil {
		t.Fatal(err)
	}
	db, err = nfOpenWindowsDNSDatabase(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	next := &CacheFile{DB: db, saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry)}
	got, expiry, ok := next.LoadDNSCache("fixture", "one.test.", 1)
	if !ok || !bytes.Equal(got, []byte{1,2,3}) || !expiry.Equal(expires) {
		t.Fatal("private database lost committed record")
	}
	t.Log("PASS private NTFS bbolt restart and native lock contention")
}

func TestNFWindowsDNSStorageRejectsUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"missing", "public-dir", "public-file", "hardlink", "oversize", "truncated", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			extraDir, extraFile := "", ""
			if kind == "public-dir" { extraDir = "(A;;FR;;;WD)" }
			if kind == "public-file" { extraFile = "(A;;FR;;;WD)" }
			path := nfWindowsStorageFixture(t, extraDir, extraFile, kind != "missing" && kind != "hardlink" && kind != "symlink")
			var target string
			switch kind {
			case "hardlink", "symlink":
				target = filepath.Join(t.TempDir(), "target.db")
				if err := os.WriteFile(target, []byte("untouched"), 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "hardlink" {
					if err := os.Link(target, path); err != nil { t.Fatal(err) }
				} else if err := os.Symlink(target, path); err != nil {
					t.Skipf("symlink creation unavailable: %v", err)
				}
			case "oversize":
				if err := os.Truncate(path, maxOptionalRootDNSFileBytes+1); err != nil { t.Fatal(err) }
			case "truncated":
				if err := os.WriteFile(path, []byte("truncated"), 0600); err != nil { t.Fatal(err) }
			}
			var want error
			switch kind {
			case "public-dir", "public-file":
				want = errNFWindowsDNSACL
			case "hardlink":
				want = errNFWindowsDNSHardLink
			case "oversize":
				want = errNFWindowsDNSSize
			case "truncated":
				want = errNFWindowsDNSTruncated
			case "symlink":
				want = errNFWindowsDNSReparse
			case "missing":
				want = windows.STATUS_OBJECT_NAME_NOT_FOUND
			}
			if file, err := nfOpenPreparedWindowsDNSFile(path, 0, 0); err == nil {
				file.Close()
				t.Fatal("unsafe file admitted")
			} else if !errors.Is(err, want) {
				t.Fatalf("file rejected for wrong reason: got %v, want %v", err, want)
			}
			if db, err := nfOpenWindowsDNSDatabase(path); err == nil {
				db.Close()
				t.Fatal("unsafe database admitted")
			} else if !errors.Is(err, want) {
				t.Fatalf("database rejected for wrong reason: got %v, want %v", err, want)
			}
			t.Logf("PASS exact storage rejection: %s", kind)
			if kind == "missing" {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatal("missing file created")
				}
			}
			if target != "" {
				raw, err := os.ReadFile(target)
				if err != nil || string(raw) != "untouched" {
					t.Fatal("external target modified")
				}
			}
			if kind == "truncated" {
				raw, err := os.ReadFile(path)
				if err != nil || string(raw) != "truncated" {
					t.Fatal("truncated file modified")
				}
			}
		})
	}
}

func TestNFWindowsDNSStorageRejectsPathAliases(t *testing.T) {
	for _, path := range []string{
		"cache.db",
		"C:nf-windows-dns-cache-v1\\cache.db",
		"\\\\server\\share\\nf-windows-dns-cache-v1\\cache.db",
		"\\\\?\\C:\\nf-windows-dns-cache-v1\\cache.db",
		"C:\\a\\..\\nf-windows-dns-cache-v1\\cache.db",
		"C:\\a.\\nf-windows-dns-cache-v1\\cache.db",
		"C:\\a:stream\\nf-windows-dns-cache-v1\\cache.db",
		"C:\\nf-dns-cache-v1\\cache.db",
	} {
		if _, _, err := nfWindowsDNSPathParts(path); err == nil {
			t.Errorf("unexpected admitted path %q", path)
		}
	}
}
