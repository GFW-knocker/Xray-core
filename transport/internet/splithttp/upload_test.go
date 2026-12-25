package splithttp

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol/tls/cert"
	"github.com/GFW-knocker/Xray-core/testing/servers/tcp"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
)

// slowLink forwards to a port and delivers its answers late, so that POSTs are still open when the upload has
// moved on by a client or two.
func slowLink(t *testing.T, to net.Port) net.Port {
	t.Helper()
	port := tcp.PickPort()
	l, err := net.Listen("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
	common.Must(err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, to).NetAddr())
			if err != nil {
				client.Close()
				return
			}
			go func() { io.Copy(server, client); server.Close() }()
			go func() {
				defer client.Close()
				type late struct {
					b  []byte
					at time.Time
				}
				queue := make(chan late, 4096)
				go func() {
					defer close(queue)
					for {
						b := make([]byte, 4096)
						n, err := server.Read(b)
						if err != nil {
							return
						}
						queue <- late{b[:n], time.Now().Add(150 * time.Millisecond)}
					}
				}()
				for p := range queue {
					time.Sleep(time.Until(p.at))
					if _, err := client.Write(p.b); err != nil {
						return
					}
				}
			}()
		}
	}()
	return port
}

// A packet-up upload outlives several XMUX clients. None of them may be closed
// while it still has POSTs of this upload.
func TestLongUploadOverManyClients(t *testing.T) {
	const size = 100 * 1000
	received := make(chan int, 1)
	port := tcp.PickPort()
	ct, ctHash := cert.MustGenerate(nil, cert.CommonName("localhost"))
	security := &tls.Config{
		Certificate:          []*tls.Certificate{tls.ParseCertificate(ct)},
		PinnedPeerCertSha256: [][]byte{ctHash[:]},
		NextProtocol:         []string{"h2"},
	}
	l, err := ListenXH(t.Context(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName: "xhttp", ProtocolSettings: &Config{Path: "/up"}, SecurityType: "tls", SecuritySettings: security,
	}, func(_ context.Context, conn stat.Connection) {
		go func() {
			n, _ := io.Copy(io.Discard, conn)
			received <- int(n)
		}()
	})
	common.Must(err)
	defer l.Close()

	d, err := NewDialer(t.Context(), &internet.MemoryStreamConfig{
		ProtocolName: "xhttp", SecurityType: "tls", SecuritySettings: security,
		ProtocolSettings: &Config{
			Path: "/up", Mode: "packet-up",
			ScMinPostsIntervalMs: &RangeConfig{From: 10, To: 10},
			Xmux:                 &XmuxConfig{HMaxRequestTimes: &RangeConfig{From: 5, To: 5}},
		},
	})
	common.Must(err)
	defer common.Close(d)
	conn, err := d.Dial(t.Context(), net.TCPDestination(net.LocalHostIP, slowLink(t, port)))
	common.Must(err)
	for sent := 0; sent < size; sent += 1000 {
		if _, err := conn.Write(make([]byte, 1000)); err != nil {
			t.Fatalf("cut after %d bytes: %v", sent, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(500 * time.Millisecond)
	conn.Close()
	select {
	case n := <-received:
		if n != size {
			t.Fatalf("%d of %d bytes arrived", n, size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server never saw the end of the upload")
	}
}
