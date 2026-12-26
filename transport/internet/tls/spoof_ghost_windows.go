//go:build windows

package tls

import (
	"io"
	"syscall"

	"golang.org/x/sys/windows"
)

// sendGhostBytes sends b in one piece.
func sendGhostBytes(raw syscall.RawConn, b []byte) (n int, err error) {
	werr := raw.Write(func(fd uintptr) bool {
		var sent uint32
		buf := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
		// without an OVERLAPPED it returns when the data is in the send buffer
		err = windows.WSASend(windows.Handle(fd), &buf, 1, &sent, windows.MSG_OOB, nil, nil)
		n = int(sent)
		return true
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
