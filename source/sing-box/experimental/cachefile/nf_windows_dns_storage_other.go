//go:build !windows

package cachefile

import "os"

func prepareDesktopDNS(_ string) error { return os.ErrPermission }

func (c *CacheFile) EnableOptionalWindowsDNS() error { return os.ErrPermission }
func nfWindowsDNSReservedPath(_ string) bool { return false }
