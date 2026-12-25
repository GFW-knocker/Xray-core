package masque

import (
	"context"
	gonet "net"
	"testing"
	"time"

	xnet "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/finalmask/udphop"
)

// noDeadlines is a socket like the one a chained outbound gives: it ignores
// read deadlines.
type noDeadlines struct{ xnet.PacketConn }

func (noDeadlines) SetDeadline(time.Time) error     { return nil }
func (noDeadlines) SetReadDeadline(time.Time) error { return nil }

type noDeadlinesMask struct{}

func (noDeadlinesMask) WrapPacketConnClient(_ context.Context, conn xnet.PacketConn, _ *xnet.Destination, _ *internet.MaskDialer) (xnet.PacketConn, error) {
	return noDeadlines{conn}, nil
}

func (noDeadlinesMask) WrapPacketConnServer(_ context.Context, conn xnet.PacketConn) (xnet.PacketConn, error) {
	return conn, nil
}

// An outbound that closes while the edge has not answered yet: the dial has to
// end with it, on every kind of socket, or it holds dialMu and the socket for
// good.
func TestDialEndsWhenOutboundCloses(t *testing.T) {
	for name, mask := range map[string]internet.UDPMask{
		"port rotation": &udphop.Config{PacketLocal: true, PacketsMin: 4, PacketsMax: 6, IntervalMin: 30, IntervalMax: 30},
		"chained":       noDeadlinesMask{},
	} {
		t.Run(name, func(t *testing.T) {
			silent, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer silent.Close()

			owner, closeOutbound := context.WithCancel(t.Context())
			defer closeOutbound()
			masks := internet.NewFinalMask(nil, []internet.UDPMask{mask}, nil)
			masks.OwnerCtx = owner
			handler := handlerForRoutingEdge(t, startRoutingEdge(t), []string{clientAddress + "/32"})
			handler.streamSettings = &internet.MemoryStreamConfig{FinalMask: masks}
			handler.endpoint = xnet.DestinationFromAddr(silent.LocalAddr())

			done := make(chan error, 1)
			go func() {
				_, err := handler.dialH3(owner)
				done <- err
			}()
			time.Sleep(300 * time.Millisecond)
			closeOutbound()
			select {
			case err := <-done:
				if err == nil {
					t.Error("connected to a silent edge")
				}
			case <-time.After(5 * time.Second):
				t.Error("the dial outlived its outbound")
			}
		})
	}
}
