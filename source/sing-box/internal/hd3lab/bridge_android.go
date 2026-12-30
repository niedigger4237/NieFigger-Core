//go:build nf_hd3_lab && cgo

package main

/*
#cgo LDFLAGS: -llog
#include <stdlib.h>
long long hd_bind(int fd, long long generation);
void hd_event(const char *stage);
*/
import "C"
import (
	"errors"
	"unsafe"
)

type androidVPN struct{}

func (androidVPN) BindHandshakeDetourSocket(fd int, expected int64) (int64, error) {
	v := int64(C.hd_bind(C.int(fd), C.longlong(expected)))
	if v <= 0 {
		return 0, errors.New("Android rejected socket")
	}
	return v, nil
}

//export HDTest
func HDTest(data *C.char) C.int {
	if run([]byte(C.GoString(data)), androidVPN{}, func(s string) {
		msg := C.CString(s)
		defer C.free(unsafe.Pointer(msg))
		C.hd_event(msg)
	}) {
		return 1
	}
	return 0
}
