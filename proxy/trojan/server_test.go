package trojan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/pipe"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/session"
)

type dispatcherFunc func(net.Destination, *buf.Link)

func (f dispatcherFunc) Dispatch(ctx context.Context, dest net.Destination) (*buf.Link, error) {
	upReader, upWriter := pipe.New(pipe.WithoutSizeLimit())
	downReader, downWriter := pipe.New(pipe.WithoutSizeLimit())
	f(dest, &buf.Link{Reader: upReader, Writer: downWriter})
	return &buf.Link{Reader: downReader, Writer: upWriter}, nil
}

func (f dispatcherFunc) DispatchLink(ctx context.Context, dest net.Destination, link *buf.Link) error {
	f(dest, link)
	return nil
}

// requestConn is a connection whose whole request arrives in one read, together with err.
type requestConn struct {
	net.Conn
	request []byte
	err     error
}

func (c *requestConn) Read(b []byte) (int, error) {
	n := copy(b, c.request)
	c.request = c.request[n:]
	return n, c.err
}

func (c *requestConn) Write(b []byte) (int, error)     { return len(b), nil }
func (c *requestConn) SetReadDeadline(time.Time) error { return nil }
func (c *requestConn) RemoteAddr() net.Addr            { return &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 1} }

func TestFirstReadWithError(t *testing.T) {
	account, err := (&Account{Password: "password"}).AsAccount()
	common.Must(err)
	validator := NewValidator(t.Context())
	common.Must(validator.Add(&protocol.MemoryUser{Email: "test@example.com", Account: account}))
	server := &Server{policyManager: &policy.Instance{}, validator: validator}

	var request bytes.Buffer
	common.Must2((&ConnWriter{Writer: &request, Target: net.TCPDestination(net.DomainAddress("example.com"), 80), Account: account.(*MemoryAccount)}).Write([]byte("hello")))

	for _, c := range []struct {
		err    error
		served bool
	}{{io.EOF, true}, {errors.New("broken"), false}} {
		payload := make(chan string, 1)
		dispatcher := dispatcherFunc(func(dest net.Destination, link *buf.Link) {
			go func() {
				var got buf.MultiBufferContainer
				buf.Copy(link.Reader, &got)
				common.Close(link.Writer)
				payload <- got.MultiBuffer.String()
			}()
		})
		err := server.Process(session.ContextWithInbound(t.Context(), &session.Inbound{}), net.Network_TCP, &requestConn{request: request.Bytes(), err: c.err}, dispatcher)
		if !c.served {
			if err == nil {
				t.Error("a request that came with ", c.err, " was accepted")
			}
			continue
		}
		common.Must(err)
		select {
		case got := <-payload:
			if got != "hello" {
				t.Errorf("got payload %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no request was dispatched")
		}
	}
}
