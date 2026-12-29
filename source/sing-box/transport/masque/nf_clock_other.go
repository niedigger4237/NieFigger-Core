//go:build !windows

package masque

import "time"

type setupStamp = time.Time

func setupNow() setupStamp { return time.Now() }
