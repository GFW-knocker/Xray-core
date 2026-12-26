//go:build !unix && !windows

package tls

import (
	"syscall"

	"github.com/GFW-knocker/Xray-core/common/errors"
)

func sendGhostBytes(syscall.RawConn, []byte) (int, error) {
	return 0, errors.New("ghost is not supported on this platform")
}
