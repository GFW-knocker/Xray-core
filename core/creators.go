package core

import (
	"context"

	"github.com/GFW-knocker/Xray-core/app/commander"
	logcommand "github.com/GFW-knocker/Xray-core/app/log/command"
	observatorycommand "github.com/GFW-knocker/Xray-core/app/observatory/command"
	proxymancommand "github.com/GFW-knocker/Xray-core/app/proxyman/command"
	routercommand "github.com/GFW-knocker/Xray-core/app/router/command"
	statscommand "github.com/GFW-knocker/Xray-core/app/stats/command"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/proxy"
	"github.com/GFW-knocker/Xray-core/proxy/dns"
	"github.com/GFW-knocker/Xray-core/proxy/dokodemo"
	"github.com/GFW-knocker/Xray-core/proxy/freedom"
	"github.com/GFW-knocker/Xray-core/proxy/http"
	"github.com/GFW-knocker/Xray-core/proxy/hysteria"
	"github.com/GFW-knocker/Xray-core/proxy/loopback"
	"github.com/GFW-knocker/Xray-core/proxy/shadowsocks"
	"github.com/GFW-knocker/Xray-core/proxy/shadowsocks_2022"
	"github.com/GFW-knocker/Xray-core/proxy/socks"
	"github.com/GFW-knocker/Xray-core/proxy/trojan"
	"github.com/GFW-knocker/Xray-core/proxy/tun"
	vlessinbound "github.com/GFW-knocker/Xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/GFW-knocker/Xray-core/proxy/vless/outbound"
	vmessinbound "github.com/GFW-knocker/Xray-core/proxy/vmess/inbound"
	vmessoutbound "github.com/GFW-knocker/Xray-core/proxy/vmess/outbound"
	"github.com/GFW-knocker/Xray-core/proxy/wireguard"
	"google.golang.org/protobuf/proto"
)

// Creator pairs a configuration type with its constructor.
type Creator[F any] struct {
	NewConfig func() proto.Message
	Build     F
}

type (
	ProxyInboundCreator   = Creator[func(context.Context, proto.Message) (proxy.Inbound, error)]
	ProxyOutboundCreator  = Creator[func(context.Context, proto.Message) (proxy.Outbound, error)]
	CommandServiceCreator = Creator[func(context.Context, proto.Message) (commander.Service, error)]
)

// ProxyInbounds maps protobuf message names to inbound creators. Update it before creating instances or handlers.
var ProxyInbounds = map[string]ProxyInboundCreator{
	serial.GetMessageType((*dokodemo.Config)(nil)):                        inboundCreator(dokodemo.New),
	serial.GetMessageType((*http.ServerConfig)(nil)):                      inboundCreator(http.NewServer),
	serial.GetMessageType((*hysteria.ServerConfig)(nil)):                  inboundCreator(hysteria.NewServer),
	serial.GetMessageType((*shadowsocks.ServerConfig)(nil)):               inboundCreator(shadowsocks.NewServer),
	serial.GetMessageType((*shadowsocks_2022.ServerConfig)(nil)):          inboundCreator(shadowsocks_2022.NewServer),
	serial.GetMessageType((*shadowsocks_2022.MultiUserServerConfig)(nil)): inboundCreator(shadowsocks_2022.NewMultiServer),
	serial.GetMessageType((*shadowsocks_2022.RelayServerConfig)(nil)):     inboundCreator(shadowsocks_2022.NewRelayServer),
	serial.GetMessageType((*socks.ServerConfig)(nil)):                     inboundCreator(socks.NewServer),
	serial.GetMessageType((*trojan.ServerConfig)(nil)):                    inboundCreator(trojan.NewServer),
	serial.GetMessageType((*tun.Config)(nil)):                             inboundCreator(tun.New),
	serial.GetMessageType((*vlessinbound.Config)(nil)):                    inboundCreator(vlessinbound.New),
	serial.GetMessageType((*vmessinbound.Config)(nil)):                    inboundCreator(vmessinbound.New),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): inboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Server, error) {
		if cfg.IsClient {
			return nil, errors.New("WireGuard inbound requires a server configuration")
		}
		return wireguard.NewServer(ctx, cfg)
	}),
}

// ProxyOutbounds maps protobuf message names to outbound creators. Update it before creating instances or handlers.
var ProxyOutbounds = map[string]ProxyOutboundCreator{
	serial.GetMessageType((*dns.Config)(nil)):                    outboundCreator(dns.New),
	serial.GetMessageType((*freedom.Config)(nil)):                outboundCreator(freedom.New),
	serial.GetMessageType((*http.ClientConfig)(nil)):             outboundCreator(http.NewClient),
	serial.GetMessageType((*hysteria.ClientConfig)(nil)):         outboundCreator(hysteria.NewClient),
	serial.GetMessageType((*loopback.Config)(nil)):               outboundCreator(loopback.New),
	serial.GetMessageType((*shadowsocks.ClientConfig)(nil)):      outboundCreator(shadowsocks.NewClient),
	serial.GetMessageType((*shadowsocks_2022.ClientConfig)(nil)): outboundCreator(shadowsocks_2022.NewClient),
	serial.GetMessageType((*socks.ClientConfig)(nil)):            outboundCreator(socks.NewClient),
	serial.GetMessageType((*trojan.ClientConfig)(nil)):           outboundCreator(trojan.NewClient),
	serial.GetMessageType((*vlessoutbound.Config)(nil)):          outboundCreator(vlessoutbound.New),
	serial.GetMessageType((*vmessoutbound.Config)(nil)):          outboundCreator(vmessoutbound.New),
	serial.GetMessageType((*wireguard.DeviceConfig)(nil)): outboundCreator(func(ctx context.Context, cfg *wireguard.DeviceConfig) (*wireguard.Handler, error) {
		if !cfg.IsClient {
			return nil, errors.New("WireGuard outbound requires a client configuration")
		}
		return wireguard.NewClient(ctx, cfg)
	}),
}

// CommandServices maps protobuf message names to gRPC service creators. Update it before creating instances.
var CommandServices = map[string]CommandServiceCreator{
	serial.GetMessageType((*commander.ReflectionConfig)(nil)): commandCreator(commander.NewReflectionService),
	serial.GetMessageType((*logcommand.Config)(nil)):          commandCreator(logcommand.NewService),
	serial.GetMessageType((*observatorycommand.Config)(nil)):  commandCreator(observatorycommand.NewService),
	serial.GetMessageType((*proxymancommand.Config)(nil)):     commandCreator(proxymancommand.NewService),
	serial.GetMessageType((*routercommand.Config)(nil)):       commandCreator(routercommand.NewService),
	serial.GetMessageType((*statscommand.Config)(nil)):        commandCreator(statscommand.NewService),
}

func inboundCreator[T proxy.Inbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyInboundCreator {
	return ProxyInboundCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (proxy.Inbound, error) {
			return build(ctx, config.(P))
		},
	}
}

func outboundCreator[T proxy.Outbound, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) ProxyOutboundCreator {
	return ProxyOutboundCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (proxy.Outbound, error) {
			return build(ctx, config.(P))
		},
	}
}

func commandCreator[T commander.Service, C any, P interface {
	*C
	proto.Message
}](build func(context.Context, P) (T, error)) CommandServiceCreator {
	return CommandServiceCreator{
		NewConfig: func() proto.Message { return P(new(C)) },
		Build: func(ctx context.Context, config proto.Message) (commander.Service, error) {
			return build(ctx, config.(P))
		},
	}
}

func decodeConfig[F any](message *serial.TypedMessage, creators map[string]Creator[F], kind string) (F, proto.Message, error) {
	var zero F
	if message == nil {
		return zero, nil, errors.New("missing ", kind, " configuration")
	}
	creator, ok := creators[message.Type]
	if !ok {
		return zero, nil, errors.New("unsupported ", kind, " configuration: ", message.Type)
	}
	config := creator.NewConfig()
	if err := proto.Unmarshal(message.Value, config); err != nil {
		return zero, nil, errors.New("failed to decode ", kind, " configuration: ", message.Type).Base(err)
	}
	return creator.Build, config, nil
}

// NewInboundProxy builds the proxy and returns its decoded configuration.
func NewInboundProxy(ctx context.Context, message *serial.TypedMessage) (proxy.Inbound, proto.Message, error) {
	build, config, err := decodeConfig(message, ProxyInbounds, "inbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, config)
	return p, config, err
}

// NewOutboundProxy builds the proxy and returns its decoded configuration.
func NewOutboundProxy(ctx context.Context, message *serial.TypedMessage) (proxy.Outbound, proto.Message, error) {
	build, config, err := decodeConfig(message, ProxyOutbounds, "outbound proxy")
	if err != nil {
		return nil, nil, err
	}
	p, err := build(ctx, config)
	return p, config, err
}
