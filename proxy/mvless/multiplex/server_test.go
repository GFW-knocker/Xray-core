package multiplex_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/common/task"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/multiplex"
	"github.com/GFW-knocker/Xray-core/transport"
	"github.com/GFW-knocker/Xray-core/transport/pipe"
)

func newLinkPair() (*transport.Link, *transport.Link) {
	opt := pipe.WithoutSizeLimit()
	uplinkReader, uplinkWriter := pipe.New(opt)
	downlinkReader, downlinkWriter := pipe.New(opt)

	uplink := &transport.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	downlink := &transport.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	return uplink, downlink
}

func TestRegressionOutboundLeak(t *testing.T) {
	originalOutbounds := []*session.Outbound{{}}
	serverCtx := session.ContextWithOutbounds(context.Background(), originalOutbounds)

	websiteUplink, websiteDownlink := newLinkPair()

	dispatch := func(ctx context.Context, dest net.Destination, link *transport.Link) error {
		// Emulate DefaultDispatcher's context mutation while forwarding real data.
		ob := session.OutboundsFromContext(ctx)[0]
		ob.Target = dest
		return task.Run(ctx,
			func() error { return buf.Copy(link.Reader, websiteDownlink.Writer) },
			func() error { return buf.Copy(websiteDownlink.Reader, link.Writer) })
	}

	multiplexServerUplink, multiplexServerDownlink := newLinkPair()
	multiplex.NewServerWorker(serverCtx, dispatch, multiplexServerUplink)

	client := multiplex.NewClientWorker(context.Background(), *multiplexServerDownlink, multiplex.ClientStrategy{})

	clientCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("www.example.com"), 80),
	}})

	multiplexClientUplink, multiplexClientDownlink := newLinkPair()

	dispatched := make(chan error, 1)
	go func() {
		dispatched <- multiplex.Dispatch(clientCtx, multiplexClientUplink, func(ctx context.Context, s *multiplex.Session) error {
			if !client.TryAdmit(ctx, s) {
				return fmt.Errorf("unable to admit test child")
			}
			return nil
		})
	}()
	defer func() {
		client.Close()
		if err := <-dispatched; err != nil {
			t.Error("failed to dispatch: ", err)
		}
	}()

	{
		b := buf.FromBytes([]byte("hello"))
		common.Must(multiplexClientDownlink.Writer.WriteMultiBuffer(buf.MultiBuffer{b}))
	}

	resMb, err := websiteUplink.Reader.ReadMultiBuffer()
	common.Must(err)
	res := resMb.String()
	if res != "hello" {
		t.Error("upload: ", res)
	}

	{
		b := buf.FromBytes([]byte("world"))
		common.Must(websiteUplink.Writer.WriteMultiBuffer(buf.MultiBuffer{b}))
	}

	resMb, err = multiplexClientDownlink.Reader.ReadMultiBuffer()
	common.Must(err)
	res = resMb.String()
	if res != "world" {
		t.Error("download: ", res)
	}

	outbounds := session.OutboundsFromContext(serverCtx)
	if outbounds[0] != originalOutbounds[0] {
		t.Error("outbound got reassigned: ", outbounds[0])
	}

	if outbounds[0].Target.Address != nil {
		t.Error("outbound target got leaked: ", outbounds[0].Target.String())
	}
}
