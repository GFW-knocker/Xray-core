//go:build !linux && !windows

package internet

import "github.com/GFW-knocker/Xray-core/common/errors"

// SetTTL sets the TTL of what the socket fd sends.
func SetTTL(uintptr, bool, int) error {
	return errors.New("setting the TTL is not supported on this platform")
}
