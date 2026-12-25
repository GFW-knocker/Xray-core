package routing

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// Dispatcher dispatches inbound requests to outbound handlers based on rules.
//
// xray:api:stable
type Dispatcher interface {
	// Dispatch returns a Ray for transporting data for the given request.
	Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error)
	DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error
}
