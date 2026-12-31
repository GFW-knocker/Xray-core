package freedom

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// GFW-knocker addition: fragment.packets = "fakehost2".

const (
	// Longest request head that is still rewritten.
	maxRequestHead = 64 * 1024
	// Longest answer to the first request, head and body.
	maxFirstAnswer = 256 * 1024
	// How long to wait for that answer.
	firstAnswerTimeout = 7 * time.Second
)

var (
	headEnd        = []byte("\r\n\r\n")
	requestMethods = []string{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH "}
)

type requestState int

const (
	stateHead    requestState = iota // a request head comes next
	stateBody                        // left bytes, then the state in next
	stateChunk                       // the size line of a chunk comes next
	stateTrailer                     // a line after the last chunk comes next
	stateRaw                         // everything else is passed on as it is
)

// hostRewriter is the uplink of a connection whose HTTP/1.x requests get the
// absolute form of their target, and domain as their Host. What is not an
// HTTP/1.x request passes unchanged.
//
// If firstPath is set, a GET for it is sent before the first request, and
// ReadFirst takes the answer to it from the connection.
type hostRewriter struct {
	ctx       context.Context
	conn      net.Conn
	raw       buf.Writer
	domain    string
	firstPath string

	started bool // there was a request
	state   requestState
	next    requestState
	left    int64
	pending []byte // an incomplete head, or an incomplete line, which has been sent already

	access   sync.Mutex
	asked    bool // the first request is sent
	answered bool // the server sent something without being asked
	done     chan error
}

func newHostRewriter(ctx context.Context, conn net.Conn, config *Fragment) *hostRewriter {
	return &hostRewriter{
		ctx:       ctx,
		conn:      conn,
		raw:       buf.NewWriter(conn),
		domain:    config.Host1Domain,
		firstPath: config.FirstRequest,
		done:      make(chan error, 1),
	}
}

// WriteMultiBuffer implements buf.Writer.
func (w *hostRewriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.state == stateRaw {
		return w.raw.WriteMultiBuffer(mb)
	}
	if n := int64(mb.Len()); w.state == stateBody && n < w.left {
		w.left -= n
		return w.raw.WriteMultiBuffer(mb)
	}

	defer buf.ReleaseMulti(mb)
	// One write for all of it, so that a head and its body stay together.
	out := make([]byte, 0, int(mb.Len())+512)
	for _, b := range mb {
		var err error
		if out, err = w.rewrite(out, b.Bytes()); err != nil {
			return err
		}
	}
	return w.write(out)
}

// Flush sends an incomplete head, when nothing comes after it.
func (w *hostRewriter) Flush() error {
	if w.state != stateHead {
		return nil
	}
	pending := w.pending
	w.pending = nil
	return w.write(pending)
}

func (w *hostRewriter) write(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	return buf.WriteAllBytes(w.conn, b, nil)
}

// rewrite appends to out what is to be sent for b.
func (w *hostRewriter) rewrite(out, b []byte) ([]byte, error) {
	for len(b) > 0 {
		switch w.state {
		case stateHead:
			w.pending = append(w.pending, b...)
			end := bytes.Index(w.pending, headEnd)
			if !isRequest(w.pending) || (end < 0 && len(w.pending) > maxRequestHead) {
				out = append(out, w.pending...)
				w.pending, w.state = nil, stateRaw
				return out, nil
			}
			if end < 0 {
				return out, nil
			}
			end += len(headEnd)
			head := w.pending[:end]
			b = w.pending[end:]
			w.pending = nil
			var err error
			if out, err = w.request(out, head); err != nil {
				return nil, err
			}
		case stateBody:
			n := min(int64(len(b)), w.left)
			out = append(out, b[:n]...)
			b = b[n:]
			if w.left -= n; w.left == 0 {
				w.state = w.next
			}
		case stateChunk, stateTrailer:
			end := bytes.IndexByte(b, '\n') + 1
			if end == 0 {
				end = len(b)
			}
			out = append(out, b[:end]...)
			w.pending = append(w.pending, b[:end]...)
			b = b[end:]
			if w.pending[len(w.pending)-1] == '\n' {
				w.line(string(bytes.TrimSpace(w.pending)))
				w.pending = nil
			} else if len(w.pending) > maxRequestHead {
				w.pending, w.state = nil, stateRaw
			}
		case stateRaw:
			return append(out, b...), nil
		}
	}
	return out, nil
}

// line takes a complete line of a chunked body, which has been sent already.
func (w *hostRewriter) line(line string) {
	if w.state == stateTrailer {
		if line == "" {
			w.state = stateHead
		}
		return
	}
	size, _, _ := strings.Cut(line, ";")
	n, err := strconv.ParseUint(strings.TrimSpace(size), 16, 62)
	switch {
	case err != nil:
		w.state = stateRaw
	case n == 0:
		w.state = stateTrailer
	default:
		w.state, w.next, w.left = stateBody, stateChunk, int64(n)+2 // with the line end after the chunk
	}
}

// isRequest reports whether b is, or can become, the start of a request.
func isRequest(b []byte) bool {
	for _, method := range requestMethods {
		n := min(len(b), len(method))
		if string(b[:n]) == method[:n] {
			return true
		}
	}
	return false
}

// request appends the rewritten head to out and sets the state for what
// follows it. Only the target and the value of Host are changed.
func (w *hostRewriter) request(out, head []byte) ([]byte, error) {
	lines := strings.Split(strings.TrimSuffix(string(head), "\r\n\r\n"), "\r\n")
	method, rest, _ := strings.Cut(lines[0], " ")
	target, version, _ := strings.Cut(rest, " ")
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		w.state = stateRaw
		return append(out, head...), nil
	}

	var host, agent, length string
	var upgrade, chunked bool
	for i, line := range lines[1:] {
		name, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch strings.ToLower(name) {
		case "host":
			if host == "" {
				host = value
			}
			lines[i+1] = name + ": " + w.domain
		case "user-agent":
			agent = value
		case "content-length":
			length = value
		case "transfer-encoding":
			chunked = strings.HasSuffix(strings.ToLower(value), "chunked")
		case "upgrade":
			upgrade = true
		}
	}

	switch {
	case upgrade:
		w.state = stateRaw
	case chunked:
		w.state = stateChunk
	case length != "":
		n, err := strconv.ParseUint(length, 10, 63)
		if err != nil {
			w.state = stateRaw
		} else if n > 0 {
			w.state, w.next, w.left = stateBody, stateHead, int64(n)
		}
	}

	started := w.started
	w.started = true
	if host == "" {
		return append(out, head...), nil
	}
	if !started {
		if err := w.sendFirst(agent); err != nil {
			return nil, err
		}
	}
	switch {
	case strings.HasPrefix(target, "/"):
		target = "http://" + host + target
	case target == "*":
		target = "http://" + host
	}
	lines[0] = method + " " + target + " " + version
	out = append(out, strings.Join(lines, "\r\n")...)
	return append(out, headEnd...), nil
}

// sendFirst sends the first request and waits until ReadFirst has the answer
// to it.
func (w *hostRewriter) sendFirst(agent string) error {
	w.access.Lock()
	w.asked = w.firstPath != "" && !w.answered
	asked := w.asked
	w.access.Unlock()
	if !asked {
		return nil
	}

	request := "GET " + w.firstPath + " HTTP/1.1\r\nHost: " + w.domain + "\r\n"
	if agent != "" {
		request += "User-Agent: " + agent + "\r\n"
	}
	if err := w.write([]byte(request + "Accept: */*\r\n\r\n")); err != nil {
		return err
	}
	timer := time.NewTimer(firstAnswerTimeout)
	defer timer.Stop()
	select {
	case err := <-w.done:
		return err
	case <-timer.C:
		return errors.New("fakehost2: no answer to the first request")
	case <-w.ctx.Done():
		return w.ctx.Err()
	}
}

// ReadFirst returns what the server sent before the regular copy of the
// downlink may start: nothing if that was the answer to the first request. It
// has to run at the same time as the writes.
func (w *hostRewriter) ReadFirst() (buf.MultiBuffer, error) {
	if w.firstPath == "" {
		return nil, nil
	}
	b := buf.New()
	_, err := b.ReadFrom(w.conn)

	w.access.Lock()
	asked := w.asked
	w.answered = true
	w.access.Unlock()

	if !asked {
		if b.IsEmpty() {
			b.Release()
			if errors.Cause(err) == io.EOF { // the regular copy will see it too
				err = nil
			}
			return nil, err
		}
		return buf.MultiBuffer{b}, nil
	}

	defer b.Release()
	var rest []byte
	if err == nil {
		rest, err = w.readAnswer(b.Bytes())
	}
	if err != nil {
		err = errors.New("fakehost2: bad answer to the first request").Base(err)
	}
	w.done <- err
	return buf.MergeBytes(nil, rest), err
}

// readAnswer reads the answer that starts with b, and returns what came after it.
func (w *hostRewriter) readAnswer(b []byte) ([]byte, error) {
	reader := bufio.NewReader(io.LimitReader(io.MultiReader(bytes.NewReader(b), w.conn), maxFirstAnswer))
	for {
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			return nil, err
		}
		if response.StatusCode >= 100 && response.StatusCode < 200 {
			continue
		}
		if response.Close {
			return nil, errors.New("the server closes the connection, status ", response.Status)
		}
		if _, err := io.Copy(io.Discard, response.Body); err != nil {
			return nil, err
		}
		errors.LogDebug(w.ctx, "fakehost2: first request answered, status ", response.Status)
		return reader.Peek(reader.Buffered())
	}
}
