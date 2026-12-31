package tls

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Android kills an app that uses the separate call on x86.
func getMeminfo(fd int, mem unsafe.Pointer, size *uint32) syscall.Errno {
	const callGetsockopt = 15
	args := struct {
		fd, level, name uintptr
		mem             unsafe.Pointer
		size            *uint32
	}{uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO, mem, size}
	_, _, errno := unix.Syscall(unix.SYS_SOCKETCALL, callGetsockopt, uintptr(unsafe.Pointer(&args)), 0)
	return errno
}
