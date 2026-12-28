package shadowsocks_2022

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	gonet "net"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	"github.com/GFW-knocker/Xray-core/app/proxyman/outbound"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
)

type dialerFunc func() (stat.Connection, error)

func (f dialerFunc) Dial(context.Context, net.Destination) (stat.Connection, error) { return f() }

// firstRead returns its data and err in one read, and err alone after that.
type firstRead struct {
	data string
	err  error
}

func (r *firstRead) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb := buf.MergeBytes(nil, []byte(r.data))
	r.data = ""
	return mb, r.err
}

func (r *firstRead) ReadMultiBufferTimeout(time.Duration) (buf.MultiBuffer, error) {
	return r.ReadMultiBuffer()
}

func TestClientFirstPayloadWithError(t *testing.T) {
	method, err := GetCipherMethod(MethodAES128GCM)
	common.Must(err)
	key := make([]byte, method.KeySaltLength)
	common.Must2(io.ReadFull(rand.Reader, key))
	target := net.TCPDestination(net.DomainAddress("example.com"), 80)

	for _, c := range []struct {
		err  error
		want string
	}{{io.EOF, "hello"}, {errors.New("broken"), ""}} {
		client, server := gonet.Pipe()
		common.Must(server.SetDeadline(time.Now().Add(10 * time.Second)))
		received := make(chan string, 1)
		go func() {
			defer server.Close()
			header := make([]byte, method.KeySaltLength+RequestHeaderFixedChunkLength+AEADTagSize)
			if _, err := io.ReadFull(server, header); err != nil {
				received <- err.Error()
				return
			}
			aead, err := method.NewAEAD(DeriveSessionSubKey(key, header[:method.KeySaltLength], method.KeySaltLength))
			common.Must(err)
			request, err := ReadClientRequestHeaderWithFixed(NewStreamReader(server, aead), header[method.KeySaltLength:])
			if err != nil {
				received <- err.Error()
				return
			}
			received <- string(request.EarlyData)
		}()

		o := &Outbound{
			parent:        &outbound.Handler{Transport: dialerFunc(func() (stat.Connection, error) { return client, nil })},
			server:        net.TCPDestination(net.LocalHostIP, 443),
			method:        method,
			pskList:       [][]byte{key},
			finalPSK:      key,
			policyManager: &policy.Instance{},
		}
		// the server closes without an answer, so an error is expected here
		_ = o.Process(session.ContextWithOutbounds(t.Context(), []*session.Outbound{{Target: target}}), &buf.Link{
			Reader: &firstRead{data: "hello", err: c.err},
			Writer: buf.Discard,
		})
		if got := <-received; got != c.want {
			t.Errorf("data with %v: server received %q, want %q", c.err, got, c.want)
		}
	}
}
