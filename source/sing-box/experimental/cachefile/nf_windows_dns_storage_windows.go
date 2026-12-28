package cachefile

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/sagernet/bbolt"
	"golang.org/x/sys/windows"
)

const nfWindowsDNSCacheDir = "nf-windows-dns-cache-v1"

var (
	errNFWindowsDNSReparse = fmt.Errorf("DNS storage reparse point: %w", os.ErrPermission)
	errNFWindowsDNSHardLink = fmt.Errorf("DNS storage link count: %w", os.ErrPermission)
	errNFWindowsDNSSize = fmt.Errorf("DNS storage exceeds size limit: %w", os.ErrInvalid)
	errNFWindowsDNSTruncated = fmt.Errorf("DNS storage truncated: %w", os.ErrInvalid)
	errNFWindowsDNSACL = fmt.Errorf("DNS storage ACL or owner rejected: %w", os.ErrPermission)
	errNFWindowsDNSCorrupt = fmt.Errorf("DNS storage read-only integrity check failed: %w", os.ErrInvalid)
)

// EnableOptionalWindowsDNS is an explicit pre-initialize admission step.
// Callers must reject an error, never fall through to ordinary disk storage.
// No JSON/Box/CLI caller is enabled until scoped DNS integration is ready.
func (c *CacheFile) EnableOptionalWindowsDNS() error {
	if c.optionalRootDNS || c.optionalWindowsDNSOpen != nil || !c.storeDNS ||
		c.storeFakeIP || c.storeRDRC || c.storeWARPConfig || c.storeMASQUEConfig || c.storeSubscriptions ||
		c.disableExpire || c.DB != nil {
		return os.ErrPermission
	}
	if _, _, err := nfWindowsDNSPathParts(c.path); err != nil {
		return err
	}
	c.optionalWindowsDNSOpen = nfOpenWindowsDNSDatabase
	return nil
}

// This experimental storage backend only admits a pre-created, DNS-only
// database. The eventual app/service owns preparation and recovery. Never
// create, unlink, repair ACLs or replace a file from this open path.
func nfOpenWindowsDNSDatabase(path string) (*bbolt.DB, error) {
	file, err := nfOpenPreparedWindowsDNSFile(path, 0, 0)
	if err != nil {
		return nil, err
	}
	// Keep the exclusive-share handle for the entire check/open sequence.
	// Never reopen by pathname after validating the database.
	if err := nfWindowsDNSReadOnlyPreflight(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	db, err := bbolt.Open(path, 0600, &bbolt.Options{
		Timeout: 200*time.Millisecond,
		MaxSize: maxOptionalRootDNSFileBytes,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return file, nil
		},
	})
	if err != nil {
		return nil, err
	}
	if err := checkDatabase(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// The pinned bbolt Windows mmap grows the writable file before validating
// its metadata. Use the very same file object for read-only validation,
// avoiding a path replacement or competing writable open between checks.
func nfWindowsDNSReadOnlyPreflight(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		// Only a pre-provisioned empty file may be initialized.
		return nil
	}
	process, err := windows.GetCurrentProcess()
	if err != nil {
		return err
	}
	var duplicate windows.Handle
	if err := windows.DuplicateHandle(process, windows.Handle(file.Fd()), process, &duplicate,
		windows.GENERIC_READ|windows.SYNCHRONIZE, false, 0); err != nil {
		return err
	}
	reader := os.NewFile(uintptr(duplicate), file.Name())
	if reader == nil {
		_ = windows.CloseHandle(duplicate)
		return os.ErrInvalid
	}
	db, err := bbolt.Open(file.Name(), 0600, &bbolt.Options{
		ReadOnly: true,
		Timeout: 200*time.Millisecond,
		MaxSize: maxOptionalRootDNSFileBytes,
		OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			return reader, nil
		},
	})
	if err != nil {
		// bbolt owns and closes the duplicate even on open failure.
		// Closing the original in the caller also releases the file object.
		return errors.Join(errNFWindowsDNSCorrupt, err)
	}
	checkErr := checkDatabase(db)
	// This pinned bbolt uses the last byte-range offset (-1..0) for its
	// shared/exclusive LockFileEx lock, but skips explicit read-only unlock
	// on close. A duplicate can retain the same file object, so release
	// the shared lock explicitly before handing off to the writable open.
	unlockErr := windows.UnlockFileEx(duplicate, 0, 1, 0, &windows.Overlapped{
		Offset: ^uint32(0), OffsetHigh: ^uint32(0),
	})
	closeErr := db.Close()
	runtime.KeepAlive(file)
	if checkErr != nil {
		return errors.Join(errNFWindowsDNSCorrupt, checkErr, unlockErr, closeErr)
	}
	return errors.Join(unlockErr, closeErr)
}

func nfWindowsDNSPathParts(path string) (string, []string, error) {
	volume := filepath.VolumeName(path)
	if len(volume) != 2 || volume[1] != ':' ||
		!((volume[0] >= 'A' && volume[0] <= 'Z') || (volume[0] >= 'a' && volume[0] <= 'z')) ||
		!filepath.IsAbs(path) || path != filepath.Clean(path) ||
		strings.Contains(path, "/") || filepath.Base(path) != "cache.db" ||
		filepath.Base(filepath.Dir(path)) != nfWindowsDNSCacheDir {
		return "", nil, os.ErrPermission
	}
	parts := strings.Split(path[3:], "\\")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, ":*?\"<>|") ||
			strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", nil, os.ErrPermission
		}
	}
	return volume + "\\", parts, nil
}

// Open exactly one component relative to an already pinned directory.
// FILE_OPEN_REPARSE_POINT opens the object itself instead of following a
// final reparse target; the handle inspection below rejects reparse objects.
// Keep parent handles without FILE_SHARE_DELETE until the file is opened.
func nfWindowsDNSOpenRelative(parent windows.Handle, name string, directory bool, create *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	ntName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName: ntName,
		Attributes: windows.OBJ_CASE_INSENSITIVE,
		SecurityDescriptor: create,
	}
	var iosb windows.IO_STATUS_BLOCK
	var handle windows.Handle
	// NtCreateFile requires SYNCHRONIZE explicitly for synchronous I/O.
	access := uint32(windows.GENERIC_READ | windows.GENERIC_WRITE | windows.READ_CONTROL | windows.SYNCHRONIZE)
	options := uint32(windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	if directory {
		access = windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE
		options = windows.FILE_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT
	}
	disposition := uint32(windows.FILE_OPEN)
	if create != nil {
		// Never use FILE_OPEN_IF or any overwrite disposition. A racing
		// creator must not replace or repair an existing object.
		disposition = windows.FILE_CREATE
		if directory {
			access |= windows.FILE_WRITE_DATA // FILE_ADD_FILE on a directory
		}
	}
	// Exclusive sharing on the actual DB (not the ancestors) also
	// fences other open handles during the read-only/writable transition.
	// A contended open fails immediately rather than changing the file.
	share := uint32(0)
	if directory {
		share = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE
	}
	err = windows.NtCreateFile(&handle, access, &oa, &iosb, nil, 0,
		share, disposition, options, 0, 0)
	runtime.KeepAlive(create)
	if err != nil {
		return 0, err
	}
	return handle, nil
}

func nfWindowsDNSInspectHandle(handle windows.Handle, directory bool) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	kind, err := windows.GetFileType(handle)
	if err != nil {
		return info, err
	}
	if kind != windows.FILE_TYPE_DISK {
		return info, os.ErrPermission
	}
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return info, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return info, errNFWindowsDNSReparse
	}
	if (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return info, os.ErrPermission
	}
	if !directory {
		if info.NumberOfLinks != 1 {
			return info, errNFWindowsDNSHardLink
		}
		size := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
		if size > maxOptionalRootDNSFileBytes {
			return info, errNFWindowsDNSSize
		}
		// Empty pre-created files may be initialized by bbolt. Reject an
		// obviously truncated nonempty file without writing anything.
		if size != 0 && size < 4096 {
			return info, errNFWindowsDNSTruncated
		}
	}
	return info, nil
}

// Accept only protected explicit allow ACEs for the current user and
// LocalSystem. Do not treat inherited permissions or a NULL DACL as private.
// This deliberately strict policy may reject otherwise safe configurations.
func nfWindowsDNSCheckACL(handle windows.Handle, user *windows.SID) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if sd == nil || !sd.IsValid() {
		return errNFWindowsDNSACL
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user) {
		return errNFWindowsDNSACL
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errNFWindowsDNSACL
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount == 0 {
		return errNFWindowsDNSACL
	}
	userAllowed := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return err
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
			ace.Header.AceFlags&(windows.INHERITED_ACE|windows.INHERIT_ONLY_ACE) != 0 ||
			ace.Header.AceSize < 16 {
			return errNFWindowsDNSACL
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.IsValid() {
			return errNFWindowsDNSACL
		}
		if sid.Equals(user) {
			userAllowed = true
		} else if !sid.IsWellKnown(windows.WinLocalSystemSid) {
			return errNFWindowsDNSACL
		}
	}
	if !userAllowed {
		return errNFWindowsDNSACL
	}
	runtime.KeepAlive(sd)
	return nil
}

func nfOpenPreparedWindowsDNSFile(path string, _ int, _ os.FileMode) (*os.File, error) {
	return nfWindowsDNSWalk(path, false)
}

// PrepareWindowsDNSStorage explicitly provisions a DNS-only file. The caller
// must supply an existing app-controlled parent and run as the cache identity.
func PrepareWindowsDNSStorage(path string) error {
	return nfPrepareWindowsDNSStorage(path)
}

// nfWindowsDNSReservedPath prevents ordinary CacheFile from opening the
// dedicated directory via case or lexical path variants.
func nfWindowsDNSReservedPath(path string) bool {
	return strings.EqualFold(filepath.Base(filepath.Dir(filepath.Clean(path))), nfWindowsDNSCacheDir)
}

// nfPrepareWindowsDNSStorage is an explicit first-use provisioning
// operation, separate from bbolt's open callback. It only creates the
// dedicated directory and its empty file, never missing ancestors, never
// a missing file in a pre-existing directory. A partial first creation
// remains for explicit recovery rather than guessing whether data was lost.
// The caller must supply an app-controlled parent and use the same process
// identity for provisioning and opening. It is not wired into the CLI yet.
func nfPrepareWindowsDNSStorage(path string) error {
	file, err := nfWindowsDNSWalk(path, true)
	if err != nil {
		return err
	}
	return file.Close()
}

func nfWindowsDNSWalk(path string, prepare bool) (*os.File, error) {
	root, parts, err := nfWindowsDNSPathParts(path)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// This backend is intended for the process identity, not an
	// impersonated client. Pin the thread for the identity check and opens.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	effective, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil || !effective.User.Sid.Equals(user.User.Sid) {
		return nil, os.ErrPermission
	}
	var privateSD *windows.SECURITY_DESCRIPTOR
	if prepare {
		sid := user.User.Sid.String()
		privateSD, err = windows.SecurityDescriptorFromString("O:"+sid+"D:P(A;;FA;;;"+sid+")(A;;FA;;;SY)")
		if err != nil {
			return nil, err
		}
	}
	rootName, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return nil, err
	}
	if windows.GetDriveType(rootName) != windows.DRIVE_FIXED {
		return nil, os.ErrPermission
	}
	rootHandle, err := windows.CreateFile(rootName, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	handles := []windows.Handle{rootHandle}
	defer func() {
		for i := len(handles)-1; i >= 0; i-- {
			_ = windows.CloseHandle(handles[i])
		}
	}()
	if _, err := nfWindowsDNSInspectHandle(rootHandle, true); err != nil {
		return nil, err
	}
	var fs [32]uint16
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(rootHandle, nil, 0, nil, nil, &flags, &fs[0], uint32(len(fs))); err != nil {
		return nil, err
	}
	if windows.UTF16ToString(fs[:]) != "NTFS" || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, os.ErrPermission
	}
	parent := rootHandle
	createdDirectory := false
	for i, part := range parts {
		directory := i < len(parts)-1
		var handle windows.Handle
		if prepare && !directory && createdDirectory {
			handle, err = nfWindowsDNSOpenRelative(parent, part, false, privateSD)
		} else {
			handle, err = nfWindowsDNSOpenRelative(parent, part, directory, nil)
			if prepare && i == len(parts)-2 && errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
				handle, err = nfWindowsDNSOpenRelative(parent, part, true, privateSD)
				createdDirectory = err == nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("open prepared Windows DNS component %d (directory=%t): %w", i, directory, err)
		}
		handles = append(handles, handle)
		if _, err := nfWindowsDNSInspectHandle(handle, directory); err != nil {
			return nil, err
		}
		if i >= len(parts)-2 {
			if err := nfWindowsDNSCheckACL(handle, user.User.Sid); err != nil {
				return nil, err
			}
		}
		if directory {
			parent = handle
			continue
		}
		file := os.NewFile(uintptr(handle), path)
		if file == nil {
			return nil, os.ErrInvalid
		}
		// Transfer ownership of the checked file handle to bbolt.
		handles = handles[:len(handles)-1]
		return file, nil
	}
	return nil, os.ErrInvalid
}

func prepareDesktopDNS(path string) error { return PrepareWindowsDNSStorage(path) }

// DesktopCache operates only on the pre-existing, exclusive private database.
// Never create or truncate a database during inspection or recovery.
func DesktopCache(clear bool) (int,error) {
	dir,err:=os.Getwd()
	if err!=nil { return 0,err }
	path:=filepath.Join(dir,"data",nfWindowsDNSCacheDir,"cache.db")
	db,err:=nfOpenWindowsDNSDatabase(path)
	if err!=nil{return 0,err}
	defer db.Close()
	count:=0
	access:=db.View
	if clear {access=db.Update}
	err=access(func(tx *bbolt.Tx) error {
		parent:=tx.Bucket([]byte("\x00desktop-v1"))
		if parent==nil {return nil}
		root:=parent.Bucket(bucketDNSCache)
		if root==nil {return nil}
		if clear {return parent.DeleteBucket(bucketDNSCache)}
		return root.ForEachBucket(func(k []byte)error{
			return root.Bucket(k).ForEach(func(_,v []byte)error{
				if len(v)>=8 && int64(binary.BigEndian.Uint64(v[:8]))>time.Now().Unix(){ count++ }
				return nil
			})
		})
	})
	return count,err
}
