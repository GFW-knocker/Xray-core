package multiplex_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/pipe"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/common/task"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/multiplex"
)

func newLinkPair() (*buf.Link, *buf.Link) {
	opt := pipe.WithoutSizeLimit()
	uplinkReader, uplinkWriter := pipe.New(opt)
	downlinkReader, downlinkWriter := pipe.New(opt)

	uplink := &buf.Link{
		Reader: uplinkReader,
		Writer: downlinkWriter,
	}

	downlink := &buf.Link{
		Reader: downlinkReader,
		Writer: uplinkWriter,
	}

	return uplink, downlink
}

func TestRegressionOutboundLeak(t *testing.T) {
	originalOutbound := new(session.Outbound)
	serverCtx := session.ContextWithOutbound(context.Background(), originalOutbound)

	websiteUplink, websiteDownlink := newLinkPair()

	dispatch := func(ctx context.Context, dest net.Destination, link *buf.Link) error {
		// Emulate DefaultDispatcher's context mutation while forwarding real data.
		ob := session.OutboundFromContext(ctx)
		ob.Target = dest
		return task.Run(ctx,
			func() error { return buf.Copy(link.Reader, websiteDownlink.Writer) },
			func() error { return buf.Copy(websiteDownlink.Reader, link.Writer) })
	}

	multiplexServerUplink, multiplexServerDownlink := newLinkPair()
	multiplex.NewServerWorker(serverCtx, dispatch, multiplexServerUplink)

	client := multiplex.NewClientWorker(context.Background(), *multiplexServerDownlink, multiplex.ClientStrategy{})

	clientCtx := session.ContextWithOutbound(context.Background(), &session.Outbound{
		Target: net.TCPDestination(net.DomainAddress("www.example.com"), 80),
	})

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

	outbound := session.OutboundFromContext(serverCtx)
	if outbound != originalOutbound {
		t.Error("outbound got reassigned: ", outbound)
	}

	if outbound.Target.Address != nil {
		t.Error("outbound target got leaked: ", outbound.Target.String())
	}
}
