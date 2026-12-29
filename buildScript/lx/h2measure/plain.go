// Uninstrumented comparison. Do not allocate weak handles or modify x/net.
// Missing observations are marked -1 in the CSV, never reported as zero.
package masque

type unobserved struct{}

func (unobserved) Load() int64 { return -1 }

var NFHealthScheduled, NFHealthFired, NFPoolScheduled, NFPoolFired, NFReaders unobserved

func NFReset(int) {}

func NFCounts() (int, int, int, int, int) { return -1, -1, -1, -1, -1 }
