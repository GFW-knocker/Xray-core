package inbound

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/features/routing"
	"github.com/GFW-knocker/Xray-core/proxy/vless/multiplex"
	"github.com/GFW-knocker/Xray-core/transport"
	"github.com/GFW-knocker/Xray-core/transport/pipe"
)

// GFW-knocker: upstream #7364 left Mux.Cool to the VLESS and VMess inbounds, which
// unwrap it themselves. Deployed clients also run it over Trojan, Shadowsocks and
// SOCKS, where it arrives as a connection to this address, so the fork keeps
// accepting it on every inbound.
var muxCoolAddress = net.DomainAddress("v1.mux.cool")

// muxDispatcher unwraps Mux.Cool in front of the real dispatcher.
type muxDispatcher struct {
	routing.Dispatcher
}

// Dispatch implements routing.Dispatcher.
func (d *muxDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	if dest.Address != muxCoolAddress {
		return d.Dispatcher.Dispatch(ctx, dest)
	}

	opts := pipe.OptionsFromContext(ctx)
	uplinkReader, uplinkWriter := pipe.New(opts...)
	downlinkReader, downlinkWriter := pipe.New(opts...)
	multiplex.NewServerWorker(ctx, d.Dispatcher.DispatchLink, &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	})
	return &transport.Link{Reader: downlinkReader, Writer: uplinkWriter}, nil
}

// DispatchLink implements routing.Dispatcher.
func (d *muxDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	if dest.Address != muxCoolAddress {
		return d.Dispatcher.DispatchLink(ctx, dest, link)
	}
	worker := multiplex.NewServerWorker(ctx, d.Dispatcher.DispatchLink, link)
	<-worker.WaitClosed()
	return nil
}
