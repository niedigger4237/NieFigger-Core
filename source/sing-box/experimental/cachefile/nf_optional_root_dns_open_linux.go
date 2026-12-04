//go:build linux

package cachefile

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The directory descriptor pins the checked directory during file opening.
// The returned descriptor is the one bbolt locks and actually uses.
func openPreparedRootDNSFile(path string, _ int, _ os.FileMode) (*os.File, error) {
	dirFD, err := unix.Open(filepath.Dir(path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirFD)
	var dir unix.Stat_t
	if err := unix.Fstat(dirFD, &dir); err != nil {
		return nil, err
	}
	owner := uint32(os.Geteuid())
	if dir.Uid != owner || dir.Mode&(unix.S_IFMT|0o7777) != unix.S_IFDIR|0o700 {
		return nil, os.ErrPermission
	}
	fd, err := unix.Openat(dirFD, filepath.Base(path), unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	var info unix.Stat_t
	if err := unix.Fstat(fd, &info); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if info.Uid != owner || info.Nlink != 1 || info.Mode&(unix.S_IFMT|0o7777) != unix.S_IFREG|0o600 {
		unix.Close(fd)
		return nil, os.ErrPermission
	}
	if info.Size > maxOptionalRootDNSFileBytes {
		unix.Close(fd)
		return nil, os.ErrInvalid
	}
	return os.NewFile(uintptr(fd), path), nil
}
