package splithttp

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/testing/servers/tcp"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
)

// h1Server listens for XHTTP without TLS, which makes the client use HTTP/1.1.
func h1Server(t *testing.T, config *Config, handle func(conn stat.Connection)) net.Port {
	t.Helper()
	port := tcp.PickPort()
	config.Path = "/up"
	l, err := ListenXH(t.Context(), net.LocalHostIP, port, &internet.MemoryStreamConfig{
		ProtocolName: "xhttp", ProtocolSettings: config,
	}, func(_ context.Context, conn stat.Connection) { go handle(conn) })
	common.Must(err)
	t.Cleanup(func() { l.Close() })
	return port
}

func h1Dialer(t *testing.T) internet.Dialer {
	t.Helper()
	d, err := NewDialer(t.Context(), &internet.MemoryStreamConfig{
		ProtocolName: "xhttp",
		ProtocolSettings: &Config{
			Path: "/up", Mode: "packet-up",
			ScMinPostsIntervalMs: &RangeConfig{From: 1, To: 1},
		},
	})
	common.Must(err)
	t.Cleanup(func() { common.Close(d) })
	return d
}

// answerSize reads an upload that ends with a zero byte, and answers its size.
func answerSize(conn stat.Connection) {
	defer conn.Close()
	size, b := 0, make([]byte, 8192)
	for {
		n, err := conn.Read(b)
		size += n
		if n > 0 && b[n-1] == 0 {
			fmt.Fprintf(conn, "%d\n", size)
			return
		}
		if err != nil {
			return
		}
	}
}

// upload sends count writes of a kilobyte, each likely to be a POST, and checks the answer.
func upload(d internet.Dialer, port net.Port, count int) error {
	conn, err := d.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
	if err != nil {
		return err
	}
	defer conn.Close()
	b := make([]byte, 1000)
	for i := range b {
		b[i] = 1
	}
	for i := range count {
		if i == count-1 {
			b[len(b)-1] = 0
		}
		if _, err := conn.Write(b); err != nil {
			return err
		}
		time.Sleep(2 * time.Millisecond)
	}
	answer := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err == nil && line != fmt.Sprintf("%d\n", count*len(b)) {
			err = fmt.Errorf("the server got %q", line)
		}
		answer <- err
	}()
	select {
	case err := <-answer:
		return err
	case <-time.After(5 * time.Second):
		return fmt.Errorf("no answer")
	}
}

func uploads(t *testing.T, d internet.Dialer, port net.Port, parallel, rounds int) {
	t.Helper()
	var wg sync.WaitGroup
	for range parallel {
		wg.Go(func() {
			for round := range rounds {
				if err := upload(d, port, 6); err != nil {
					t.Errorf("round %d: %v", round, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// closingLink is an HTTP/1.1 proxy that closes a connection after some answers,
// without announcing it, like a web server's limit of requests or of idle time.
func closingLink(t *testing.T, to net.Port, answers int) net.Port {
	t.Helper()
	port := tcp.PickPort()
	l, err := net.Listen("tcp", net.TCPDestination(net.LocalHostIP, port).NetAddr())
	common.Must(err)
	t.Cleanup(func() { l.Close() })
	serve := func(client net.Conn) {
		defer client.Close()
		server, err := net.Dial("tcp", net.TCPDestination(net.LocalHostIP, to).NetAddr())
		if err != nil {
			return
		}
		defer server.Close()
		fromClient, fromServer := bufio.NewReader(client), bufio.NewReader(server)
		for range answers {
			request, err := http.ReadRequest(fromClient)
			if err != nil || request.Write(server) != nil {
				return
			}
			response, err := http.ReadResponse(fromServer, request)
			if err != nil {
				return
			}
			if request.Method == "GET" {
				fmt.Fprintf(client, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
				io.Copy(client, response.Body)
				return
			}
			if response.Write(client) != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			go serve(client)
		}
	}()
	return port
}

func TestH1UploadServerClosesIdle(t *testing.T) {
	for _, answers := range []int{1, 3} {
		t.Run(fmt.Sprint("after ", answers), func(t *testing.T) {
			port := h1Server(t, &Config{}, answerSize)
			uploads(t, h1Dialer(t), closingLink(t, port, answers), 4, 5)
		})
	}
}

func TestH1UploadGarbageCollection(t *testing.T) {
	port := h1Server(t, &Config{}, answerSize)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				runtime.GC()
			}
		}
	})
	uploads(t, h1Dialer(t), port, 16, 15)
	close(done)
	wg.Wait()
}

// An upload that the server doesn't read must not hold up the others.
func TestH1UploadBesideStalled(t *testing.T) {
	stalled := make(chan struct{})
	var first sync.Once
	release := make(chan struct{})
	defer close(release)
	port := h1Server(t, &Config{ScMaxBufferedPosts: 10}, func(conn stat.Connection) {
		stall := false
		first.Do(func() { stall = true })
		if stall {
			close(stalled)
			<-release
			conn.Close()
			return
		}
		answerSize(conn)
	})
	d := h1Dialer(t)
	conn, err := d.Dial(context.Background(), net.TCPDestination(net.LocalHostIP, port))
	common.Must(err)
	defer conn.Close()
	<-stalled
	for range 30 { // more than the server buffers
		conn.Write(make([]byte, 1000))
		time.Sleep(5 * time.Millisecond)
	}
	uploads(t, d, port, 2, 3)
}
