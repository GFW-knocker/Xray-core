//go:build !386

package tls

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func getMeminfo(fd int, mem unsafe.Pointer, size *uint32) syscall.Errno {
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
		uintptr(mem), uintptr(unsafe.Pointer(size)), 0)
	return errno
}
