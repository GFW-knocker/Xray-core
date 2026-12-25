package fragment

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

func (c *Config) WrapConnClient(_ context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	return NewConnClient(c, conn, false)
}

func (c *Config) WrapConnServer(_ context.Context, conn net.Conn) (net.Conn, error) {
	return NewConnServer(c, conn, true)
}
