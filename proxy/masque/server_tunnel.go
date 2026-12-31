package masque

import (
	"context"
	"encoding/binary"
	goerrors "errors"
	"io"
	"math"
	"math/bits"
	"net/http"
	"os"
	"time"

	"github.com/GFW-knocker/Xray-core/common/buf"
	c "github.com/GFW-knocker/Xray-core/common/ctx"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/log"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/session"
	xtun "github.com/GFW-knocker/Xray-core/proxy/tun"
	"github.com/GFW-knocker/quic-go"
	"github.com/GFW-knocker/quic-go/http3"
)

const (
	// serverQueue is how many packets wait to be sent to a client. What comes on top
	// of that is dropped, as on any link. It holds what one connection of the stack
	// sends at once.
	serverQueue = 1024
	// How long packets may wait in the queue before some are dropped, for the TCP that
	// sends them to slow down: a little for a while, or a lot at once. Otherwise one
	// download fills the queue, and on a slow path that takes seconds to get through
	// for everything else.
	queueTarget   = 50 * time.Millisecond
	queueMost     = 200 * time.Millisecond
	queueInterval = 200 * time.Millisecond
	// serverBatch is how many bytes of capsules are gathered for one write.
	serverBatch = 32 << 10
	// serverSegment is the largest packet with a TCP segment that a client is asked
	// to send over HTTP/3. Its QUIC starts with packets that hold no more, and finds
	// out only later that the path takes larger ones.
	serverSegment = 1232
)

// serverTunnel is the server's end of a tunnel. The packets of the client end here,
// in a network stack that is only for them, and go on as connections.
type serverTunnel struct {
	server *Server
	user   *protocol.MemoryUser
	// remote is where the client is now. It can move to another address.
	remote func() net.Addr
	// segment limits the packets that the client sends with TCP in them, if set.
	segment int

	stack xtun.Stack
	// queue is what goes on the stream of the request, and datagrams, if there is one,
	// what does not.
	queue     chan queued
	datagrams chan queued

	ctx    context.Context
	cancel context.CancelFunc
}

// queued is a packet that waits since a time.
type queued struct {
	*buf.Buffer
	since time.Time
}

// newTunnel opens a tunnel that lasts until the request ends, or the user is removed.
func (s *Server) newTunnel(r *http.Request, user *protocol.MemoryUser, remote func() net.Addr, datagrams bool) (*serverTunnel, error) {
	t := &serverTunnel{
		server: s,
		user:   user,
		remote: remote,
		queue:  make(chan queued, serverQueue),
	}
	if datagrams {
		t.segment = serverSegment
		t.datagrams = make(chan queued, serverQueue)
	}
	t.ctx, t.cancel = context.WithCancel(user.Account.(*MemoryAccount).ctx)
	context.AfterFunc(r.Context(), t.cancel)

	var err error
	t.stack, err = xtun.NewStack(t.ctx, xtun.StackOptions{
		Tun:         t,
		MTU:         uint32(s.mtu),
		IdleTimeout: s.policyManager.ForLevel(user.Level).Timeouts.ConnectionIdle,
		Remote:      true,
	}, t)
	if err != nil {
		t.cancel()
		return nil, errors.New("masque: failed to bring up the network stack").Base(err)
	}
	errors.LogInfo(s.ctx, "masque: tunnel open for ", user.Email, " from ", remote())
	return t, nil
}

// end lets go of everything that is in the tunnel.
func (t *serverTunnel) end() {
	t.cancel()
	t.stack.Close()
	for {
		select {
		case b := <-t.queue:
			b.Release()
		case b := <-t.datagrams:
			b.Release()
		default:
			errors.LogInfo(t.server.ctx, "masque: tunnel closed for ", t.user.Email, " from ", t.remote())
			return
		}
	}
}

// receive takes one packet of the client, as a datagram or a capsule carries it.
func (t *serverTunnel) receive(payload []byte) {
	if packet, ok := stripDatagramContext(payload); ok {
		t.stack.Input(packet)
	}
}

// readCapsules takes what comes on the stream of the request, until that ends.
func (t *serverTunnel) readCapsules(stream io.Reader) {
	defer t.cancel()
	capsules := newCapsuleReader(stream)
	for {
		kind, value, err := capsules.next()
		if err != nil {
			errors.LogDebugInner(t.ctx, err, "masque: the capsule stream ended")
			return
		}
		if kind == capsuleDatagram {
			t.receive(value)
		}
	}
}

// serveH3Tunnel is the counterpart of dialH3.
func (s *Server) serveH3Tunnel(w http.ResponseWriter, r *http.Request, conn *quic.Conn, user *protocol.MemoryUser) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	t, err := s.newTunnel(r, user, conn.RemoteAddr, true)
	if err != nil {
		errors.LogErrorInner(s.ctx, err, "masque: no tunnel for ", user.Email)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer t.end()
	// The connection is for the tunnel. Without it nothing that waits here goes on
	// waiting, and the client knows at once.
	stop := context.AfterFunc(t.ctx, func() { conn.CloseWithError(0, "") })
	defer stop()

	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(http.StatusOK)
	stream, err := streamer.HTTPStream()
	if err != nil {
		return
	}
	defer stream.Close()
	if _, err := stream.Write(s.assign); err != nil {
		return
	}

	go t.readCapsules(stream)
	go func() {
		defer t.cancel()
		for {
			payload, err := stream.ReceiveDatagram(t.ctx)
			if err != nil {
				return
			}
			t.receive(payload)
		}
	}()

	go func() {
		defer t.cancel()
		for {
			select {
			case <-t.ctx.Done():
				return
			case b := <-t.datagrams:
				// It has the context in front, as appendH3Datagram would write it.
				err := stream.SendDatagram(b.Bytes())
				var tooLarge *quic.DatagramTooLargeError
				if goerrors.As(err, &tooLarge) {
					// The client takes any packet on the stream as well.
					t.enqueue(t.queue, b.Buffer)
					continue
				}
				b.Release()
				if err != nil {
					errors.LogDebugInner(t.ctx, err, "masque: the client takes no more datagrams")
					return
				}
			}
		}
	}()
	t.writeCapsules(stream, func() error { return nil })
}

// serveH2Tunnel is the counterpart of dialH2.
func (s *Server) serveH2Tunnel(w http.ResponseWriter, r *http.Request, user *protocol.MemoryUser) {
	remote := net.DestinationFromAddr(&net.TCPAddr{})
	if d, err := net.ParseDestination("tcp:" + r.RemoteAddr); err == nil {
		remote = d
	}
	t, err := s.newTunnel(r, user, remote.RawNetAddr, false)
	if err != nil {
		errors.LogErrorInner(s.ctx, err, "masque: no tunnel for ", user.Email)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer t.end()

	response := http.NewResponseController(w)
	// Ends a write that waits for a client that takes nothing. The response must not
	// be touched after this returns, so it is waited for if it has begun.
	ended := make(chan struct{})
	stop := context.AfterFunc(t.ctx, func() {
		defer close(ended)
		response.SetWriteDeadline(time.Now())
	})
	defer func() {
		if !stop() {
			<-ended
		}
	}()

	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(s.assign); err != nil {
		return
	}
	if err := response.Flush(); err != nil {
		return
	}

	// The body ends when this returns, and with it the reader.
	go t.readCapsules(r.Body)

	t.writeCapsules(w, response.Flush)
}

// writeCapsules puts the packets of the queue on the stream of the request, as many at
// once as are waiting, until the tunnel ends.
func (t *serverTunnel) writeCapsules(stream io.Writer, flush func() error) {
	batch := make([]byte, 0, serverBatch+t.server.mtu)
	var delay queueDelay
	for {
		batch = batch[:0]
		select {
		case <-t.ctx.Done():
			return
		case b := <-t.queue:
			batch = delay.take(batch, b, len(t.queue))
		}
	gather:
		for len(batch) < serverBatch {
			select {
			case b := <-t.queue:
				batch = delay.take(batch, b, len(t.queue))
			default:
				break gather
			}
		}
		if len(batch) == 0 {
			continue
		}
		if _, err := stream.Write(batch); err != nil {
			errors.LogDebugInner(t.ctx, err, "masque: the client takes no more packets")
			return
		}
		if err := flush(); err != nil {
			return
		}
	}
}

// queueDelay decides what is dropped because the queue is slow (CoDel, RFC 8289).
type queueDelay struct {
	// above is when the delay has been above the target for long enough.
	above time.Time
	// next is when the next packet is dropped, and count how many were.
	next  time.Time
	count int
}

// take adds a packet to batch as a capsule, or drops it. behind is how many wait after it.
func (d *queueDelay) take(batch []byte, b queued, behind int) []byte {
	defer b.Release()
	// Small ones are requests, answers and acknowledgments: they are not what fills it.
	if b.Len() >= 256 && d.drop(b.since, time.Now(), behind) {
		return batch
	}
	return appendDatagramCapsule(batch, b.BytesFrom(1))
}

func (d *queueDelay) drop(since, now time.Time, behind int) bool {
	delay := now.Sub(since)
	if delay < queueTarget || behind == 0 {
		d.above = time.Time{}
		d.count = 0
		return false
	}
	if d.above.IsZero() {
		d.above = now.Add(queueInterval)
	}
	if d.count == 0 {
		if delay < queueMost && now.Before(d.above) {
			return false
		}
	} else if now.Before(d.next) {
		return false
	}
	d.count++
	d.next = now.Add(time.Duration(float64(queueInterval) / math.Sqrt(float64(d.count))))
	return true
}

// enqueue puts a packet into one of the queues, or drops it when that is full.
func (t *serverTunnel) enqueue(queue chan queued, b *buf.Buffer) error {
	select {
	case queue <- queued{b, time.Now()}:
		return nil
	default:
		b.Release()
		return errors.New("masque: the queue of the tunnel is full")
	}
}

// WritePacket implements xtun.Tun: a packet of the stack for the client. It never
// waits, for the connection that the packet is of is locked meanwhile.
func (t *serverTunnel) WritePacket(header, payload []byte) error {
	if t.segment != 0 {
		limitSegments(header, t.segment)
	}
	b := buf.NewWithSize(int32(1 + len(header) + len(payload)))
	b.Write([]byte{byte(connectIPContextID)})
	b.Write(header)
	b.Write(payload)
	if t.datagrams != nil && !isTCP(header) {
		return t.enqueue(t.datagrams, b)
	}
	return t.enqueue(t.queue, b)
}

// isTCP reports whether a packet of the stack has a TCP segment in it. Over HTTP/3
// those go on the stream too, where QUIC sends again what is lost: the TCP inside sees
// no loss then, which would slow it down far more than the path does. The rest rather
// goes missing than waits for something else.
func isTCP(header []byte) bool {
	return len(header) >= 20 && header[0]>>4 == 4 && header[9] == 6 ||
		len(header) >= 40 && header[0]>>4 == 6 && header[6] == 6
}

// limitSegments lowers what a TCP header with SYN says about the largest segment, so
// that packets with one are no larger than size.
func limitSegments(header []byte, size int) {
	var ip int
	switch {
	case !isTCP(header):
		return
	case header[0]>>4 == 4:
		ip = int(header[0]&0xf) * 4
	default:
		ip = 40
	}
	if len(header) < ip+20 || header[ip+13]&0x02 == 0 {
		return
	}
	tcp := header[ip:]
	limit := uint16(size - ip - 20)
	for i := 20; i < min(int(tcp[12]>>4)*4, len(tcp)); {
		if tcp[i] == 1 {
			i++
			continue
		}
		if i+1 >= len(tcp) || tcp[i] == 0 || tcp[i+1] < 2 {
			return
		}
		if tcp[i] == 2 && tcp[i+1] == 4 && i+4 <= len(tcp) {
			was := binary.BigEndian.Uint16(tcp[i+2:])
			if was <= limit {
				return
			}
			// RFC 1624, for an option that starts at an even byte or at an odd one.
			binary.BigEndian.PutUint16(tcp[i+2:], limit)
			sum := uint32(^binary.BigEndian.Uint16(tcp[16:]))
			if i%2 == 0 {
				sum += uint32(^was) + uint32(limit)
			} else {
				sum += uint32(bits.ReverseBytes16(^was)) + uint32(bits.ReverseBytes16(limit))
			}
			sum = sum&0xffff + sum>>16
			sum = sum&0xffff + sum>>16
			binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
			return
		}
		i += int(tcp[i+1])
	}
}

// ReadPacket implements xtun.Tun. The stack is handed its packets, it does not read.
func (t *serverTunnel) ReadPacket([]byte) ([]byte, error) { return nil, os.ErrClosed }

// Start implements xtun.Tun.
func (t *serverTunnel) Start() error { return nil }

// Close implements xtun.Tun.
func (t *serverTunnel) Close() error { return nil }

// Name implements xtun.Tun.
func (t *serverTunnel) Name() (string, error) { return "masque", nil }

// Index implements xtun.Tun.
func (t *serverTunnel) Index() (int, error) { return 0, nil }

// HandleConnection implements xtun.ConnectionHandler.
func (t *serverTunnel) HandleConnection(conn net.Conn, dest net.Destination) {
	defer conn.Close()

	ctx, cancel := context.WithCancel(t.ctx)
	defer cancel()
	ctx = c.ContextWithID(ctx, session.NewID())

	// Where the client really is. Its address in the tunnel says nothing: it is the
	// same for all of them.
	source := net.DestinationFromAddr(t.remote())
	ctx = session.ContextWithInbound(ctx, &session.Inbound{
		Name:          "masque",
		Tag:           t.server.tag,
		CanSpliceCopy: 3,
		Source:        source,
		User:          t.user,
	})
	ctx = session.ContextWithContent(ctx, &session.Content{
		SniffingRequest: t.server.sniffingRequest,
	})
	ctx = session.SubContextFromMuxInbound(ctx)
	ctx = log.ContextWithAccessMessage(ctx, &log.AccessMessage{
		From:   source,
		To:     dest,
		Status: log.AccessAccepted,
		Email:  t.user.Email,
	})
	errors.LogInfo(ctx, "processing from ", source, " to ", dest)

	writer := buf.NewWriter(conn)
	if dest.Network == net.Network_TCP {
		writer = &xtun.TCPWriter{Writer: writer}
	}
	link := &buf.Link{
		Reader: &buf.TimeoutWrapperReader{Reader: buf.NewReader(conn)},
		Writer: writer,
	}
	if err := t.server.dispatcher.DispatchLink(ctx, dest, link); err != nil {
		errors.LogInfoInner(ctx, err, "masque: connection ends")
	}
}
