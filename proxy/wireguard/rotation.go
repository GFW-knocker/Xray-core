package wireguard

import (
	"context"
	"encoding/binary"
	goerrors "errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/wireguard/device"
)

const (
	// how long a port is read after another one has taken over
	rotationLinger = 3 * time.Second

	// how long to wait for a handshake response: rotationFirstWait before the round trip
	// time is known, then three round trips, doubled with each try
	rotationFirstWait = time.Second
	rotationMinWait   = 300 * time.Millisecond

	// Peers ignore a handshake that comes sooner after the last one than
	// device.HandshakeInitationRate. This has some room for jitter.
	rotationMinGap = 2 * device.HandshakeInitationRate

	// After this many tries in a row, the device goes on with its own timing.
	rotationTries = 5
)

// rotator is the connection of an outbound with "wrotation". Each handshake of the device
// starts on a new local port, and the packets of a session stay on the port of its
// handshake. After a number of packets on one port, it asks the device for a handshake.
type rotator struct {
	limit int                            // packets on a port
	open  func() (net.PacketConn, error) // a new port
	rekey func()                         // makes the device start a handshake now

	opening sync.Mutex // one handshake at a time

	mu       sync.Mutex
	ports    map[*rotatorPort]struct{}
	sessions map[uint32]*rotatorPort // by the peer's index
	newest   *rotatorPort            // of the last handshake
	active   *rotatorPort            // of the last session
	noise    [][]byte                // for the next handshake
	index    uint32                  // the device's own, in the last handshake
	started  time.Time               // the last handshake
	waiting  bool                    // for the response to it
	asked    bool                    // for a handshake that has not started
	tries    int                     // handshakes in a row without a response
	rtt      time.Duration
	closed   bool

	unanswered time.Time // the first data since something came back
	checking   bool      // a timer for unanswered is running

	local  net.Addr
	in     chan rotatorPacket
	done   chan struct{}
	buffer sync.Pool
}

type rotatorPort struct {
	net.PacketConn
	sent int
}

type rotatorPacket struct {
	data []byte
	addr net.Addr
}

func newRotator(limit int, open func() (net.PacketConn, error), rekey func()) (net.PacketConn, error) {
	r := &rotator{
		limit:    limit,
		open:     open,
		rekey:    rekey,
		ports:    make(map[*rotatorPort]struct{}),
		sessions: make(map[uint32]*rotatorPort),
		in:       make(chan rotatorPacket, 256),
		done:     make(chan struct{}),
		buffer:   sync.Pool{New: func() any { return new([device.MaxMessageSize]byte) }},
	}
	port, err := r.openPort()
	if err != nil {
		return nil, err
	}
	r.newest, r.active = port, port
	r.local = port.LocalAddr()
	return r, nil
}

func (r *rotator) openPort() (*rotatorPort, error) {
	conn, err := r.open()
	if err != nil {
		return nil, err
	}
	port := &rotatorPort{PacketConn: conn}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		conn.Close()
		return nil, net.ErrClosed
	}
	r.ports[port] = struct{}{}
	go r.read(port)
	return port, nil
}

func (r *rotator) read(port *rotatorPort) {
	buf := r.buffer.Get().(*[device.MaxMessageSize]byte)
	defer r.buffer.Put(buf)
	for {
		n, addr, err := port.ReadFrom(buf[:])
		if err != nil {
			if goerrors.Is(err, io.EOF) || goerrors.Is(err, io.ErrClosedPipe) || goerrors.Is(err, net.ErrClosed) {
				r.lost(port)
				return
			}
			errors.LogErrorInner(context.Background(), err, "bind recv err")
			continue
		}
		if n == 0 {
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		r.received(port, data)
		select {
		case r.in <- rotatorPacket{data, addr}:
		case <-r.done:
			return
		}
	}
}

// received looks at what the device is about to get.
func (r *rotator) received(port *rotatorPort, p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case p[0] == device.MessageTransportType:
		r.unanswered = time.Time{}
	case p[0] == device.MessageResponseType && len(p) == device.MessageResponseSize:
		// It may come in on an older port: the peer sends to where the last packet it got
		// was from, and that can be one that was on its way when the handshake started.
		if !r.waiting || binary.LittleEndian.Uint32(p[8:]) != r.index {
			return
		}
		r.waiting, r.tries = false, 0
		r.rtt = time.Since(r.started)
		r.sessions[binary.LittleEndian.Uint32(p[4:])] = r.newest
		r.active = r.newest
		r.unanswered = time.Time{}
	case p[0] == device.MessageInitiationType && len(p) == device.MessageInitiationSize:
		// the peer starts one: the response and the session belong here
		r.sessions[binary.LittleEndian.Uint32(p[4:])] = port
	}
}

// lost is called when a port has closed.
func (r *rotator) lost(port *rotatorPort) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.ports[port]; !ok {
		return // by the rotator
	}
	r.remove(port)
	if port == r.active && !r.waiting {
		r.ask()
	}
}

// remove is called with the lock held.
func (r *rotator) remove(port *rotatorPort) {
	delete(r.ports, port)
	for index, p := range r.sessions {
		if p == port {
			delete(r.sessions, index)
		}
	}
}

func (r *rotator) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-r.in:
		return copy(b, p.data), p.addr, nil
	case <-r.done:
		return 0, nil, net.ErrClosed
	}
}

// holdNoise keeps a noise packet for the next handshake, and at most limit of them.
func (r *rotator) holdNoise(p []byte, limit int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.noise = append(r.noise, append([]byte(nil), p...))
	if limit = max(limit, 1); len(r.noise) > limit {
		r.noise = r.noise[len(r.noise)-limit:]
	}
}

func (r *rotator) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == device.MessageInitiationSize && p[0] == device.MessageInitiationType {
		return r.startHandshake(p, addr)
	}

	r.mu.Lock()
	port := r.newest
	switch {
	case len(p) >= device.MessageTransportHeaderSize && p[0] == device.MessageTransportType:
		port = r.sessions[binary.LittleEndian.Uint32(p[4:])]
		if port == nil {
			// its port is gone, and no other one can carry it
			r.mu.Unlock()
			return len(p), nil
		}
		port.sent++
		if port == r.active {
			if port.sent >= r.limit && !r.waiting {
				r.ask()
			}
			if len(p) > device.MessageKeepaliveSize && r.unanswered.IsZero() {
				r.unanswered = time.Now()
				if !r.checking {
					r.checking = true
					time.AfterFunc(r.answerWait(), r.checkAnswer)
				}
			}
		}
	case len(p) == device.MessageResponseSize && p[0] == device.MessageResponseType:
		if peer := r.sessions[binary.LittleEndian.Uint32(p[8:])]; peer != nil {
			port, r.active = peer, peer
			r.unanswered = time.Time{}
		}
	}
	r.mu.Unlock()
	return port.WriteTo(p, addr)
}

func (r *rotator) startHandshake(p []byte, addr net.Addr) (int, error) {
	r.opening.Lock()
	defer r.opening.Unlock()

	r.mu.Lock()
	port := r.newest
	_, usable := r.ports[port]
	usable = usable && port.sent == 0
	r.mu.Unlock()

	var err error
	if !usable {
		var fresh *rotatorPort
		if fresh, err = r.openPort(); err == nil {
			port = fresh
		}
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return 0, net.ErrClosed
	}
	old := r.newest
	r.newest = port
	if old != port {
		r.retire(old)
	}
	noise := r.noise
	r.noise = nil
	port.sent += len(noise) + 1
	r.index = binary.LittleEndian.Uint32(p[4:])
	r.waiting, r.asked = true, false
	r.started = time.Now()
	index := r.index
	time.AfterFunc(r.responseWait(), func() { r.checkResponse(index) })
	r.mu.Unlock()

	if err != nil {
		return 0, errors.New("failed to open a new port").Base(err)
	}
	for _, n := range noise {
		if _, err := port.WriteTo(n, addr); err != nil {
			return 0, err
		}
	}
	return port.WriteTo(p, addr)
}

// ask is called with the lock held.
func (r *rotator) ask() {
	if r.asked || r.closed {
		return
	}
	r.asked = true
	time.AfterFunc(rotationMinGap-time.Since(r.started), func() { // now if that has passed
		r.mu.Lock()
		closed := r.closed
		r.mu.Unlock()
		if !closed {
			r.rekey()
		}
	})
}

// responseWait is called with the lock held.
func (r *rotator) responseWait() time.Duration {
	wait := rotationFirstWait
	if r.rtt > 0 {
		wait = max(3*r.rtt, rotationMinWait)
	}
	return min(wait<<min(r.tries, rotationTries), device.RekeyTimeout)
}

// checkResponse starts another handshake if the one with this index has no response.
func (r *rotator) checkResponse(index uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.waiting && r.index == index && r.tries < rotationTries {
		r.tries++
		r.ask()
	}
}

// answerWait is called with the lock held.
func (r *rotator) answerWait() time.Duration {
	return max(4*r.rtt, time.Second)
}

// checkAnswer starts a handshake if the data sent on the active port gets nothing back.
func (r *rotator) checkAnswer() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.unanswered.IsZero() {
		r.checking = false
		return
	}
	if left := r.answerWait() - time.Since(r.unanswered); left > 0 {
		time.AfterFunc(left, r.checkAnswer)
		return
	}
	r.checking = false
	r.unanswered = time.Time{}
	if !r.waiting {
		r.ask()
	}
}

// retire closes a port once what is on its way to it has come in.
func (r *rotator) retire(port *rotatorPort) {
	time.AfterFunc(rotationLinger, func() {
		r.mu.Lock()
		if _, ok := r.ports[port]; !ok {
			r.mu.Unlock()
			return
		}
		if port == r.active { // no other session yet
			r.mu.Unlock()
			r.retire(port)
			return
		}
		r.remove(port)
		r.mu.Unlock()
		port.Close()
	})
}

func (r *rotator) Close() error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.done)
	ports := r.ports
	r.ports = nil
	clear(r.sessions)
	r.mu.Unlock()
	for port := range ports {
		port.Close()
	}
	return nil
}

func (r *rotator) LocalAddr() net.Addr              { return r.local }
func (r *rotator) SetDeadline(time.Time) error      { return nil }
func (r *rotator) SetReadDeadline(time.Time) error  { return nil }
func (r *rotator) SetWriteDeadline(time.Time) error { return nil }
