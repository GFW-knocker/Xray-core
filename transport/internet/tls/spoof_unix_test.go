//go:build unix

package tls

import (
	"github.com/GFW-knocker/Xray-core/common/net"
	"golang.org/x/sys/unix"
)

// keepGhosts sets SO_OOBINLINE.
func keepGhosts(conn *net.TCPConn) (err error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	cerr := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_OOBINLINE, 1) })
	if cerr != nil {
		return cerr
	}
	return err
}
