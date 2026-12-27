//go:build !linux && !windows

package internet

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

func resetSupported() error { return errors.New("it needs Linux, Android or Windows") }

func (r *resetRoute) find(*SocketConfig) error { return errResetSystem }

func (r *resetRoute) attempt(context.Context, int, int, *SocketConfig) (net.Conn, error) {
	return nil, errResetSystem
}
