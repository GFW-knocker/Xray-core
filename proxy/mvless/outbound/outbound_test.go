package outbound

import (
	"context"
	"errors"
	"io"
	gonet "net"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	proxyman "github.com/GFW-knocker/Xray-core/app/proxyman/outbound"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/pipe"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/common/uuid"
	"github.com/GFW-knocker/Xray-core/proxy/mvless"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/encoding"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
)

type dialerFunc func() (stat.Connection, error)

func (f dialerFunc) Dial(context.Context, net.Destination) (stat.Connection, error) { return f() }

func TestFirstPayloadWithError(t *testing.T) {
	id := uuid.New()
	account, err := (&mvless.Account{Id: id.String(), Encryption: "none"}).AsAccount()
	common.Must(err)
	user := &protocol.MemoryUser{Email: "test@example.com", Account: account}
	validator := mvless.NewMemoryValidator(t.Context())
	common.Must(validator.Add(user))
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)

	for _, c := range []struct {
		payload string
		err     error
		sent    bool
	}{{"hello", io.EOF, true}, {"hello", errors.New("broken"), false}, {"", io.EOF, false}} {
		client, server := gonet.Pipe()
		common.Must(server.SetDeadline(time.Now().Add(10 * time.Second)))
		received := make(chan string, 1)
		go func() {
			defer server.Close()
			reader := &buf.BufferedReader{Reader: buf.NewReader(server)}
			_, request, _, _, err := encoding.DecodeRequestHeader(false, nil, reader, validator)
			if err != nil {
				received <- ""
				return
			}
			b := make([]byte, len(c.payload))
			n, _ := io.ReadFull(reader, b)
			received <- string(b[:n])
			encoding.EncodeResponseHeader(server, request, &encoding.Addons{})
			server.Write([]byte("answer"))
		}()

		handler := &Handler{
			parent:        &proxyman.Handler{Transport: dialerFunc(func() (stat.Connection, error) { return client, nil })},
			server:        protocol.NewServerSpec(net.TCPDestination(net.LocalHostIP, 443), user),
			policyManager: &policy.Instance{},
			ctx:           t.Context(),
		}
		payload := iotest.DataErrReader(io.MultiReader(strings.NewReader(c.payload), iotest.ErrReader(c.err)))
		answerReader, answerWriter := pipe.New(pipe.WithoutSizeLimit())
		ctx := session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: target}})
		_, _, err := handler.process(ctx, &buf.Link{
			Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(payload)},
			Writer: answerWriter,
		}, 0)
		client.Close()

		if !c.sent {
			if err == nil {
				t.Errorf("payload %q with %v: no error", c.payload, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("payload %q with %v: %v", c.payload, c.err, err)
			continue
		}
		if got := <-received; got != c.payload {
			t.Errorf("server received %q, want %q", got, c.payload)
		}
		mb, err := answerReader.ReadMultiBuffer()
		common.Must(err)
		if got := mb.String(); got != "answer" {
			t.Errorf("got answer %q", got)
		}
	}
}
