//go:build cgo && nf_lifecycle_lab

// Package nflifetime is an opt-in test probe. No runtime packages import it.
package nflifetime

/*
#include <malloc.h>
#include <stdint.h>
static uint64_t nf_live_bytes(void) {
#if defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2,33)
 struct mallinfo2 m=mallinfo2();
 return m.uordblks+m.hblkhd;
#endif
#endif
 return 0;
}
*/
import "C"

// GlibcBytes reports allocated arena bytes plus malloc-backed mmap regions.
// A zero result may mean that the current allocator has no supported probe.
func GlibcBytes() uint64 { return uint64(C.nf_live_bytes()) }
