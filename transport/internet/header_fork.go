package internet

import (
	"context"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/dns"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/srtp"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/tls"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/utp"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/wechat"
	"github.com/GFW-knocker/Xray-core/transport/internet/headers/wireguard"
	"google.golang.org/protobuf/proto"
)

// GFW-knocker: the packet headers of the revived QUIC transport. They are kept
// out of header.go so that it stays identical to upstream.
func init() {
	addPacketHeader(func() proto.Message { return new(dns.Config) }, dns.NewDNS)
	addPacketHeader(func() proto.Message { return new(srtp.Config) }, srtp.New)
	addPacketHeader(func() proto.Message { return new(tls.PacketConfig) }, tls.New)
	addPacketHeader(func() proto.Message { return new(utp.Config) }, utp.New)
	addPacketHeader(func() proto.Message { return new(wechat.VideoConfig) }, wechat.NewVideoChat)
	addPacketHeader(func() proto.Message { return new(wireguard.WireguardConfig) }, wireguard.NewWireguard)
}

func addPacketHeader(newConfig func() proto.Message, build func(context.Context, any) (any, error)) {
	PacketHeaders[serial.GetMessageType(newConfig())] = HeaderCreator[PacketHeader]{
		NewConfig: newConfig,
		Build: func(config proto.Message) (PacketHeader, error) {
			header, err := build(context.Background(), config)
			if err != nil {
				return nil, err
			}
			if h, ok := header.(PacketHeader); ok {
				return h, nil
			}
			return nil, errors.New("not a packet header")
		},
	}
}
