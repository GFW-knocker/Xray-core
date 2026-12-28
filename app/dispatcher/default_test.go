package dispatcher

import (
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/session"
)

func newCachedReader(content string, err error) *cachedReader {
	reader := iotest.DataErrReader(io.MultiReader(strings.NewReader(content), iotest.ErrReader(err)))
	return &cachedReader{reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(reader)}}
}

func TestCachedReaderDataWithError(t *testing.T) {
	payload := buf.New()
	defer payload.Release()

	reader := newCachedReader("hello", io.EOF)
	common.Must(reader.Cache(payload, 5*time.Second))
	if got := payload.String(); got != "hello" {
		t.Errorf("sniffed %q", got)
	}
	// a second attempt meets the end and must keep what is cached
	if err := reader.Cache(payload, 5*time.Second); err != io.EOF {
		t.Errorf("second attempt: got error %v", err)
	}
	var got buf.MultiBufferContainer
	common.Must(buf.Copy(reader, &got))
	if s := got.MultiBuffer.String(); s != "hello" {
		t.Errorf("read %q after sniffing", s)
	}

	broken := errors.New("broken")
	if err := newCachedReader("hello", broken).Cache(payload, 5*time.Second); err != broken {
		t.Errorf("got error %v, want %v", err, broken)
	}
}

func TestSniffRequestWithEOF(t *testing.T) {
	const request = "GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n"
	ctx := session.ContextWithContent(t.Context(), new(session.Content))
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{Target: net.TCPDestination(net.LocalHostIP, 80)}})
	reader := newCachedReader(request, io.EOF)
	result, err := new(DefaultDispatcher).sniff(ctx, reader, false, net.Network_TCP)
	common.Must(err)
	if got := result.Domain(); got != "www.example.com" {
		t.Errorf("sniffed domain %q", got)
	}
	var got buf.MultiBufferContainer
	common.Must(buf.Copy(reader, &got))
	if s := got.MultiBuffer.String(); s != request {
		t.Errorf("read %q after sniffing", s)
	}
}
