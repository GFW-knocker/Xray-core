//go:build !linux && !windows

package tls

import (
	"syscall"

	"github.com/GFW-knocker/Xray-core/common/errors"
)

var errNoDecoy = errors.New("decoy is not supported on this platform")

func setTTL(uintptr, bool, int) error { return errNoDecoy }

func sendDecoy(syscall.RawConn, []byte, []byte, int, bool, func() error) (fresh bool, err error) {
	return true, errNoDecoy
}
