package splithttp

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	xctx "github.com/GFW-knocker/Xray-core/common/ctx"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/http2"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// GFW-knocker: upstream keeps the HTTP/1.1 connections of packet-up in a
// sync.Pool and never reads the answers. A POST got lost without an error, and
// its session hung, when the server had closed the connection or the garbage
// collector took it out of the pool, and it had to wait for the POSTs of other
// sessions before it on the same connection.

// h1Conn is an HTTP/1.1 connection for uploads. It has one request at a time.
type h1Conn struct {
	net.Conn
	reader *bufio.Reader
	cancel context.CancelFunc
	expiry *time.Timer // while it is idle
}

func (c *h1Conn) Close() error {
	c.cancel()
	return c.Conn.Close()
}

// post sends the request, which is also in packet, and waits for its answer.
// answered is false if the server may not have got it.
func (c *h1Conn) post(req *http.Request, packet []byte) (answered, reusable bool, err error) {
	if _, err := c.Write(packet); err != nil {
		return false, false, err
	}
	resp, err := http.ReadResponse(c.reader, req)
	if err != nil {
		return false, false, err
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	reusable = err == nil && !resp.Close
	if resp.StatusCode != http.StatusOK {
		return true, reusable, errors.New("bad status code: ", resp.Status)
	}
	return true, reusable, nil
}

// h1Uploader sends the POSTs of packet-up over HTTP/1.1.
type h1Uploader struct {
	access sync.Mutex
	idle   []*h1Conn // the last used one is at the end
}

func (u *h1Uploader) take() *h1Conn {
	u.access.Lock()
	defer u.access.Unlock()
	if len(u.idle) == 0 {
		return nil
	}
	conn := u.idle[len(u.idle)-1]
	u.idle = slices.Delete(u.idle, len(u.idle)-1, len(u.idle))
	conn.expiry.Stop()
	return conn
}

func (u *h1Uploader) put(conn *h1Conn) {
	u.access.Lock()
	defer u.access.Unlock()
	conn.expiry = time.AfterFunc(net.ConnIdleTimeout, func() {
		u.access.Lock()
		i := slices.Index(u.idle, conn)
		if i >= 0 {
			u.idle = slices.Delete(u.idle, i, i+1)
		}
		u.access.Unlock()
		if i >= 0 {
			conn.Close()
		}
	})
	u.idle = append(u.idle, conn)
}

// dial opens a connection that lives until it is closed or client is done.
func (u *h1Uploader) dial(ctx, client context.Context, dial http2.DialFunc) (*h1Conn, error) {
	ctx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), client)
	raw, err := dial(ctx)
	if err != nil {
		cancel()
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	return &h1Conn{Conn: raw, reader: bufio.NewReader(raw), cancel: func() { stop(); cancel() }}, nil
}

// post sends the request, which is also in packet. The server may get it twice,
// and drops the second one by its sequence number. answered is true if an error
// is the server's answer.
func (u *h1Uploader) post(ctx, client context.Context, dial http2.DialFunc, req *http.Request, packet []byte) (answered bool, err error) {
	for {
		conn := u.take()
		reused := conn != nil
		if !reused {
			if conn, err = u.dial(ctx, client, dial); err != nil {
				return false, err
			}
		}
		answered, reusable, err := conn.post(req, packet)
		if reusable {
			u.put(conn)
		} else {
			conn.Close()
		}
		// a connection that was idle may have been closed in the meantime
		if err != nil && !answered && reused && client.Err() == nil {
			continue
		}
		return answered, err
	}
}
