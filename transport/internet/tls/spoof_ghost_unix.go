//go:build unix

package tls

import (
	"io"
	"syscall"

	"golang.org/x/sys/unix"
)

// sendGhostBytes sends b in one piece.
func sendGhostBytes(raw syscall.RawConn, b []byte) (n int, err error) {
	werr := raw.Write(func(fd uintptr) bool {
		for {
			n, err = unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
			if err != unix.EINTR {
				break
			}
		}
		return err != unix.EAGAIN
	})
	if werr != nil {
		return 0, werr
	}
	if err != nil {
		return 0, err
	}
	if n < len(b) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
