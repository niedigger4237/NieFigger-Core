//go:build !windows

package cachefile

import "os"

func (c *CacheFile) EnableOptionalWindowsDNS() error { return os.ErrPermission }
func nfWindowsDNSReservedPath(_ string) bool { return false }
