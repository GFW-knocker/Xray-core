package tcplane

import (
	"context"
	"errors"

	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

// HandleDial and HandleListen: tcplane replaces the UDP socket, so it must be
// the last udp mask in the config (the one nearest the wire).
func (c *Config) HandleDial() {}

func (c *Config) HandleListen() {}

func (c *Config) WrapPacketConnClient(ctx context.Context, _ net.PacketConn, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	return newClientConn(ctx, c, dest, dialer)
}

// ListenServer implements internet.UDPListenMask: the lanes are accepted on
// the address the inbound listens on.
func (c *Config) ListenServer(ctx context.Context, addr net.Addr, listen internet.ListenTCPFunc) (net.PacketConn, error) {
	return newServerConn(ctx, c, addr, listen)
}

func (c *Config) WrapPacketConnServer(context.Context, net.PacketConn) (net.PacketConn, error) {
	return nil, errors.New("tcplane: must be the last udp mask, it opens its own sockets")
}
