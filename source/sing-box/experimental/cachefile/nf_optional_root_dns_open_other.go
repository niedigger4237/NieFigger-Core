//go:build !linux

package cachefile

import "os"

// Dedicated Android ROOT storage is unsupported on other platforms.
func openPreparedRootDNSFile(string, int, os.FileMode) (*os.File, error) {
	return nil, os.ErrPermission
}
