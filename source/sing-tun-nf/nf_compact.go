package tun

import "maps"

// Go retains buckets after delete. Only rebuild large tables after a 4x
// decline, while their existing writer owns them. Never clone flow objects.
const compactMinPeak = 1024

func shouldCompact(peak, live int) bool {
	return peak >= compactMinPeak && live <= peak/4
}

func compactMap[K comparable, V any](old map[K]V) map[K]V {
	fresh := make(map[K]V, len(old))
	maps.Copy(fresh, old)
	return fresh
}
