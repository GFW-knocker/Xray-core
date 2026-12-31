package core

import (
	"github.com/GFW-knocker/Xray-core/common/serial"
	jvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvless/outbound"
	jvmessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvmess/outbound"
	"github.com/GFW-knocker/Xray-core/proxy/masque"
	mvlessinbound "github.com/GFW-knocker/Xray-core/proxy/mvless/inbound"
	mvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/mvless/outbound"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/dnstt"
	"github.com/GFW-knocker/Xray-core/transport/internet/quic"
)

// GFW-knocker: what this fork adds to the tables in creators.go and
// transports.go. jtrojan is not here, it builds an ordinary trojan client.
//
// masque is the fork's own, both the outbound and the inbound. Upstream's masque, a client, a server and
// a transport under the same name, is not part of this fork.
func init() {
	ProxyInbounds[serial.GetMessageType((*mvlessinbound.Config)(nil))] = inboundCreator(mvlessinbound.New)
	ProxyInbounds[serial.GetMessageType((*masque.ServerConfig)(nil))] = inboundCreator(masque.NewServer)

	ProxyOutbounds[serial.GetMessageType((*mvlessoutbound.Config)(nil))] = outboundCreator(mvlessoutbound.New)
	ProxyOutbounds[serial.GetMessageType((*jvlessoutbound.Config)(nil))] = outboundCreator(jvlessoutbound.New)
	ProxyOutbounds[serial.GetMessageType((*jvmessoutbound.Config)(nil))] = outboundCreator(jvmessoutbound.New)
	ProxyOutbounds[serial.GetMessageType((*masque.Config)(nil))] = outboundCreator(masque.NewClient)

	Transports["quic"] = internet.Transport{NewConfig: func() interface{} { return new(quic.Config) }, NewDialer: quic.NewDialer, Listen: quic.Listen}
	Transports["dnstt"] = internet.Transport{NewConfig: func() interface{} { return new(dnstt.Config) }, NewDialer: internet.DialerFromFunc(dnstt.Dial)}
}
