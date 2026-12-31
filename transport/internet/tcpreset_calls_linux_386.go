package internet

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Android kills an app that uses the separate calls for sockets on x86, which its
// libc doesn't use either. This is what unix.Connect and unix.Sendto do.
const (
	callConnect = 3
	callSendto  = 11
)

func rawConnect(fd int, sa *unix.RawSockaddrInet4) syscall.Errno {
	args := struct {
		fd   uintptr
		sa   unsafe.Pointer
		size uintptr
	}{uintptr(fd), unsafe.Pointer(sa), unix.SizeofSockaddrInet4}
	_, _, errno := unix.RawSyscall(unix.SYS_SOCKETCALL, callConnect, uintptr(unsafe.Pointer(&args)), 0)
	return errno
}

// rawOpen connects with data, and returns how much of it went out.
func rawOpen(fd int, data []byte, sa *unix.RawSockaddrInet4) (int, syscall.Errno) {
	args := struct {
		fd     uintptr
		data   unsafe.Pointer
		length uintptr
		flags  uintptr
		sa     unsafe.Pointer
		size   uintptr
	}{uintptr(fd), unsafe.Pointer(&data[0]), uintptr(len(data)), unix.MSG_FASTOPEN | unix.MSG_DONTWAIT, unsafe.Pointer(sa), unix.SizeofSockaddrInet4}
	n, _, errno := unix.RawSyscall(unix.SYS_SOCKETCALL, callSendto, uintptr(unsafe.Pointer(&args)), 0)
	if errno != 0 {
		return 0, errno
	}
	return int(n), 0
}
