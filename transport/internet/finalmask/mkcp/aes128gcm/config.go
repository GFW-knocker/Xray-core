package aes128gcm

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

func (c *Config) HeaderConn() {}

func (c *Config) WrapPacketConnClient(_ context.Context, conn net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return NewConnClient(c, conn)
}

func (c *Config) WrapPacketConnServer(_ context.Context, conn net.PacketConn) (net.PacketConn, error) {
	return NewConnServer(c, conn)
}
