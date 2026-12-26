//go:build windows

package tls

import (
	"syscall"

	"github.com/GFW-knocker/Xray-core/common/net"
)

const soOOBInline = 0x100

// keepGhosts sets SO_OOBINLINE.
func keepGhosts(conn *net.TCPConn) (err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	cerr := raw.Control(func(fd uintptr) { err = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, soOOBInline, 1) })
	if cerr != nil {
		return cerr
	}
	return err
}
