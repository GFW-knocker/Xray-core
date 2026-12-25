package core_test

import (
	"testing"

	"github.com/GFW-knocker/Xray-core/app/dispatcher"
	appdns "github.com/GFW-knocker/Xray-core/app/dns"
	"github.com/GFW-knocker/Xray-core/app/dns/localdns"
	"github.com/GFW-knocker/Xray-core/app/proxyman"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/common/uuid"
	. "github.com/GFW-knocker/Xray-core/core"
	"github.com/GFW-knocker/Xray-core/proxy/dokodemo"
	"github.com/GFW-knocker/Xray-core/proxy/vmess"
	"github.com/GFW-knocker/Xray-core/proxy/vmess/outbound"
	"github.com/GFW-knocker/Xray-core/testing/servers/tcp"
	"google.golang.org/protobuf/proto"
)

func TestXrayDefaultDNS(t *testing.T) {
	instance, err := New(&Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if _, ok := instance.DNS().(*localdns.Client); !ok {
		t.Fatalf("default DNS client = %T", instance.DNS())
	}
}

func TestXrayEmptyDNSWithoutDispatcher(t *testing.T) {
	instance, err := New(&Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&appdns.Config{}),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = instance.Close() })
	if _, ok := instance.DNS().(*appdns.DNS); !ok {
		t.Fatalf("configured DNS client = %T", instance.DNS())
	}
}

func TestXrayClose(t *testing.T) {
	port := tcp.PickPort()

	userID := uuid.New()
	config := &Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
		Inbound: []*InboundHandlerConfig{
			{
				ReceiverSettings: serial.ToTypedMessage(&proxyman.ReceiverConfig{
					PortList: &net.PortList{
						Range: []*net.PortRange{net.SinglePortRange(port)},
					},
					Listen: net.NewIPOrDomain(net.LocalHostIP),
				}),
				ProxySettings: serial.ToTypedMessage(&dokodemo.Config{
					RewriteAddress:  net.NewIPOrDomain(net.LocalHostIP),
					RewritePort:     uint32(0),
					AllowedNetworks: []net.Network{net.Network_TCP},
				}),
			},
		},
		Outbound: []*OutboundHandlerConfig{
			{
				ProxySettings: serial.ToTypedMessage(&outbound.Config{
					Receiver: &protocol.ServerEndpoint{
						Address: net.NewIPOrDomain(net.LocalHostIP),
						Port:    uint32(0),
						User: &protocol.User{
							Account: serial.ToTypedMessage(&vmess.Account{
								Id: userID.String(),
							}),
						},
					},
				}),
			},
		},
	}

	cfgBytes, err := proto.Marshal(config)
	common.Must(err)

	server, err := StartInstance("protobuf", cfgBytes)
	common.Must(err)
	server.Close()
}
