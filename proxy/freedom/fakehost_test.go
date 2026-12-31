package freedom

import (
	"bufio"
	"bytes"
	"context"
	"io"
	gonet "net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// sink keeps what is written to it.
type sink struct {
	net.Conn
	bytes.Buffer
	writes int
}

func (s *sink) Write(b []byte) (int, error) {
	s.writes++
	return s.Buffer.Write(b)
}

func (s *sink) Read(b []byte) (int, error) { return 0, io.EOF }

func toMultiBuffer(s string) buf.MultiBuffer { return buf.MergeBytes(nil, []byte(s)) }

func TestHostRewriter(t *testing.T) {
	get := "GET /a?b=c HTTP/1.1\r\nHost: real.example\r\nX: y\r\n\r\n"
	getOut := "GET http://real.example/a?b=c HTTP/1.1\r\nHost: other.example\r\nX: y\r\n\r\n"
	upgrade := "GET /ws HTTP/1.1\r\nHost: real.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
	upgradeOut := "GET http://real.example/ws HTTP/1.1\r\nHost: other.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"

	post := func(target, host, body string) string {
		return "POST " + target + " HTTP/1.1\r\nhost: " + host + "\r\nContent-Length: 49\r\n\r\n" + body
	}
	chunked := func(target, host string) string {
		return "POST " + target + " HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"31;x=y\r\n" + get + "\r\n1\r\nz\r\n0\r\nTrailer: 1\r\n\r\n"
	}
	if len(get) != 49 {
		t.Fatal("wrong length in the test: ", len(get))
	}
	noHost := "GET / HTTP/1.0\r\n\r\n"
	large := "PUT /l HTTP/1.1\r\nHost: real.example\r\nContent-Length: 30000\r\n\r\n" + strings.Repeat("a", 30000)

	cases := []struct{ name, in, out string }{
		{"get", get, getOut},
		{"several", get + get + get, getOut + getOut + getOut},
		{"port", strings.Replace(get, "real.example", "real.example:8080", 1), strings.Replace(getOut, "real.example", "real.example:8080", 1)},
		{"absolute", "GET http://real.example/a HTTP/1.1\r\nHost: real.example\r\n\r\n", "GET http://real.example/a HTTP/1.1\r\nHost: other.example\r\n\r\n"},
		{"asterisk", "OPTIONS * HTTP/1.1\r\nHost: real.example\r\n\r\n", "OPTIONS http://real.example HTTP/1.1\r\nHost: other.example\r\n\r\n"},
		{"request in a body", post("/p", "real.example", get) + get, post("http://real.example/p", "other.example", get) + getOut},
		{"request in a chunk", chunked("/c", "real.example") + get, chunked("http://real.example/c", "other.example") + getOut},
		{"request after an upgrade", upgrade + get + "\x00\x01", upgradeOut + get + "\x00\x01"},
		{"large body", large + get, strings.Replace(strings.Replace(large, "PUT /l", "PUT http://real.example/l", 1), "Host: real", "Host: other", 1) + getOut},
		{"no host", noHost + get, noHost + getOut},
		{"incomplete head", get + "GET /b HTTP/1.1\r\nHost: re", getOut + "GET /b HTTP/1.1\r\nHost: re"},
		{"incomplete chunk size", strings.TrimSuffix(chunked("/c", "real.example"), "\r\nTrailer: 1\r\n\r\n"), strings.TrimSuffix(chunked("http://real.example/c", "other.example"), "\r\nTrailer: 1\r\n\r\n")},
		{"tls", "\x16\x03\x01\x02\x00" + get, "\x16\x03\x01\x02\x00" + get},
		{"http2", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"},
		{"not http", "GET something else\r\n\r\n" + get, "GET something else\r\n\r\n" + get},
		{"bad length", strings.Replace(post("/p", "real.example", get), "49", "-1", 1), strings.Replace(post("http://real.example/p", "other.example", get), "49", "-1", 1)},
		{"bad chunk", "POST /c HTTP/1.1\r\nHost: real.example\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + get, "POST http://real.example/c HTTP/1.1\r\nHost: other.example\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n" + get},
		{"endless head", "GET /" + strings.Repeat("a", maxRequestHead), "GET /" + strings.Repeat("a", maxRequestHead)},
		{"empty", "", ""},
	}
	for _, c := range cases {
		for _, size := range []int{1, 2, 7, 1000, 8192, len(c.in) + 1} {
			if size < 7 && len(c.in) > 40000 {
				continue
			}
			conn := new(sink)
			w := newHostRewriter(context.Background(), conn, &Fragment{Host1Domain: "other.example"})
			for in := c.in; in != ""; {
				n := min(size, len(in))
				if err := w.WriteMultiBuffer(toMultiBuffer(in[:n])); err != nil {
					t.Fatal(c.name, size, err)
				}
				in = in[n:]
			}
			if err := w.Flush(); err != nil {
				t.Fatal(c.name, size, err)
			}
			if got := conn.String(); got != c.out {
				t.Errorf("%s, %d bytes at a time:\ngot  %.300q\nwant %.300q", c.name, size, got, c.out)
			}
		}
	}

	conn := new(sink)
	w := newHostRewriter(context.Background(), conn, &Fragment{Host1Domain: "other.example"})
	if err := w.WriteMultiBuffer(toMultiBuffer(large)); err != nil || conn.writes != 1 {
		t.Error("a head and its body took ", conn.writes, " writes, ", err)
	}
}

// serve answers the requests of one connection with answers, in order, and
// returns the Host and target of every request.
func serve(conn net.Conn, answers ...string) <-chan []string {
	seen := make(chan []string, 1)
	go func() {
		var requests []string
		reader := bufio.NewReader(conn)
		for _, answer := range answers {
			r, err := http.ReadRequest(reader)
			if err != nil {
				break
			}
			requests = append(requests, r.Header.Get("User-Agent")+" "+r.RequestURI)
			if _, err := io.WriteString(conn, answer); err != nil {
				break
			}
		}
		seen <- requests
	}()
	return seen
}

func TestHostRewriterFirstRequest(t *testing.T) {
	request := "GET /ws HTTP/1.1\r\nHost: real.example\r\nUser-Agent: agent\r\n\r\n"
	reply := "HTTP/1.1 101 Switching Protocols\r\n\r\n"
	for _, c := range []struct {
		name, answer string
		ok           bool
	}{
		{"length", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", true},
		{"no body", "HTTP/1.1 204 No Content\r\n\r\n", true},
		{"chunked", "HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", true},
		{"early hints", "HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n" + strings.Repeat("a", 20000), true},
		{"close", "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 5\r\n\r\nhello", false},
		{"until close", "HTTP/1.1 200 OK\r\n\r\nhello", false},
		{"too long", "HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n" + strings.Repeat("a", maxFirstAnswer), false},
		{"not http", "hello, this is something else\r\n", false},
	} {
		client, server := gonet.Pipe()
		seen := serve(server, c.answer, reply)
		w := newHostRewriter(context.Background(), client, &Fragment{Host1Domain: "other.example", FirstRequest: "/first"})
		written := make(chan error, 1)
		go func() { written <- w.WriteMultiBuffer(toMultiBuffer(request)) }()

		mb, err := w.ReadFirst()
		if (err == nil) != c.ok || !mb.IsEmpty() {
			t.Errorf("%s: read %q, %v", c.name, mb.String(), err)
		}
		if !c.ok {
			if err := <-written; err == nil {
				t.Error(c.name, ": the request was sent")
			}
			client.Close()
			continue
		}
		got := make([]byte, len(reply))
		if _, err := io.ReadFull(client, got); err != nil || string(got) != reply {
			t.Errorf("%s: got %q, %v", c.name, got, err)
		}
		if err := <-written; err != nil {
			t.Error(c.name, err)
		}
		if requests := strings.Join(<-seen, "|"); requests != "agent /first|agent http://real.example/ws" {
			t.Error(c.name, ": requests ", requests)
		}
		client.Close()
	}
}

func TestHostRewriterServerFirst(t *testing.T) {
	client, server := gonet.Pipe()
	defer client.Close()
	w := newHostRewriter(context.Background(), client, &Fragment{Host1Domain: "other.example", FirstRequest: "/first"})
	go io.WriteString(server, "220 ready\r\n")
	if mb, err := w.ReadFirst(); err != nil || mb.String() != "220 ready\r\n" {
		t.Fatal(mb.String(), err)
	}
	go w.WriteMultiBuffer(toMultiBuffer("HELO example\r\n"))
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 14)
	if _, err := io.ReadFull(server, got); err != nil || string(got) != "HELO example\r\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestHostRewriterClosed(t *testing.T) {
	// Before a request the regular copy reports the end, after it the request fails.
	w := newHostRewriter(context.Background(), new(sink), &Fragment{Host1Domain: "other.example", FirstRequest: "/first"})
	if mb, err := w.ReadFirst(); err != nil || !mb.IsEmpty() {
		t.Fatal(mb, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	client, server := gonet.Pipe()
	go io.Copy(io.Discard, server)
	w = newHostRewriter(ctx, client, &Fragment{Host1Domain: "other.example", FirstRequest: "/first"})
	time.AfterFunc(50*time.Millisecond, cancel)
	if err := w.WriteMultiBuffer(toMultiBuffer("GET / HTTP/1.1\r\nHost: real.example\r\n\r\n")); err != context.Canceled {
		t.Fatal(err)
	}
	server.Close()
	if _, err := w.ReadFirst(); err == nil {
		t.Fatal("no error after the connection was closed")
	}
}
