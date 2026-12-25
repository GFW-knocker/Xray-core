package commander

import (
	"github.com/GFW-knocker/Xray-core/app/log"
	"github.com/GFW-knocker/Xray-core/app/observatory"
	"github.com/GFW-knocker/Xray-core/app/outbound"
	"github.com/GFW-knocker/Xray-core/app/proxyman/inbound"
	"github.com/GFW-knocker/Xray-core/app/router"
	"github.com/GFW-knocker/Xray-core/app/stats"
	"github.com/GFW-knocker/Xray-core/core/configpb"
)

// Dependencies supplies the built-in service factories with their instance's components.
type Dependencies struct {
	Logger      *log.Instance
	Observatory observatory.Observatory
	Router      *router.Router
	Stats       *stats.Instance
	Inbound     *inbound.Manager
	Outbound    outbound.Manager
	AddInbound  func(*configpb.InboundHandlerConfig) error
	AddOutbound func(*configpb.OutboundHandlerConfig) error
}
