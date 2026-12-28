package quic

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"syscall"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/quic-go"
)

// sysConn applies the transport's header and encryption to every datagram.
// The socket under it is a plain UDP socket, or whatever the FinalMask built
// when the stream settings carry one.
type sysConn struct {
	conn   net.PacketConn
	header internet.PacketHeader
	auth   cipher.AEAD
}

// udpSysConn is a sysConn over a plain UDP socket. It adds the socket methods
// quic-go looks for (buffer sizes, and SyscallConn for the don't-fragment
// bit), so that a plain socket is driven exactly as before FinalMask support.
// A masked socket gets none of them: it may be several sockets, or none.
type udpSysConn struct {
	*sysConn
	udp udpSocket
}

// udpSocket is a plain UDP socket: a *net.UDPConn, or the wrapper
// internet.ListenSystemUDP puts around one on Windows. Masks don't have these.
type udpSocket interface {
	SetReadBuffer(bytes int) error
	SetWriteBuffer(bytes int) error
	SyscallConn() (syscall.RawConn, error)
}

func wrapSysConn(rawConn net.PacketConn, config *Config) (net.PacketConn, error) {
	header, err := getHeader(config)
	if err != nil {
		return nil, err
	}
	auth, err := getAuth(config)
	if err != nil {
		return nil, err
	}
	c := &sysConn{
		conn:   rawConn,
		header: header,
		auth:   auth,
	}
	if udp, ok := rawConn.(udpSocket); ok {
		return &udpSysConn{sysConn: c, udp: udp}, nil
	}
	return c, nil
}

var (
	errInvalidPacket  = errors.New("invalid packet")
	errPacketTooLarge = errors.New("packet too large")
)

func (c *sysConn) readFromInternal(p []byte) (int, net.Addr, error) {
	buffer := getBuffer()
	defer putBuffer(buffer)

	nBytes, addr, err := c.conn.ReadFrom(buffer)
	if err != nil {
		return 0, nil, err
	}

	payload := buffer[:nBytes]
	if c.header != nil {
		if len(payload) <= int(c.header.Size()) {
			return 0, nil, errInvalidPacket
		}
		payload = payload[c.header.Size():]
	}

	if c.auth == nil {
		n := copy(p, payload)
		return n, addr, nil
	}

	if len(payload) <= c.auth.NonceSize() {
		return 0, nil, errInvalidPacket
	}

	nonce := payload[:c.auth.NonceSize()]
	payload = payload[c.auth.NonceSize():]

	// Open appends into p's array only while the plaintext fits; past that it
	// returns a fresh slice, and quic-go would then slice its own buffer to a
	// length it does not have and panic. Anyone holding the key could send such
	// a packet, so drop it here.
	if len(payload)-c.auth.Overhead() > len(p) {
		return 0, nil, errInvalidPacket
	}

	p, err = c.auth.Open(p[:0], nonce, payload, nil)
	if err != nil {
		return 0, nil, errInvalidPacket
	}

	return len(p), addr, nil
}

func (c *sysConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.header == nil && c.auth == nil {
		return c.conn.ReadFrom(p)
	}

	for {
		n, addr, err := c.readFromInternal(p)
		if err != nil && err != errInvalidPacket {
			return 0, nil, err
		}
		if err == nil {
			return n, addr, nil
		}
	}
}

func (c *sysConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.header == nil && c.auth == nil {
		return c.conn.WriteTo(p, addr)
	}

	buffer := getBuffer()
	defer putBuffer(buffer)

	payload := buffer
	n := 0
	overhead := 0
	if c.header != nil {
		overhead += int(c.header.Size())
	}
	if c.auth != nil {
		overhead += c.auth.NonceSize() + c.auth.Overhead()
	}
	// quic-go never sends this much (its packets stay within 1452 bytes), but
	// failing the write beats Seal outgrowing the pooled buffer and panicking
	if len(p)+overhead > len(buffer) {
		return 0, errPacketTooLarge
	}
	if c.header != nil {
		c.header.Serialize(payload)
		n = int(c.header.Size())
	}

	if c.auth == nil {
		nBytes := copy(payload[n:], p)
		n += nBytes
	} else {
		nounce := payload[n : n+c.auth.NonceSize()]
		common.Must2(rand.Read(nounce))
		n += c.auth.NonceSize()
		pp := c.auth.Seal(payload[:n], nounce, p, nil)
		n = len(pp)
	}

	return c.conn.WriteTo(payload[:n], addr)
}

func (c *sysConn) Close() error {
	return c.conn.Close()
}

func (c *sysConn) LocalAddr() net.Addr {
	return c.conn.LocalAddr()
}

func (c *sysConn) SetDeadline(t time.Time) error {
	return c.conn.SetDeadline(t)
}

func (c *sysConn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

func (c *sysConn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

func (c *udpSysConn) SetReadBuffer(bytes int) error {
	return c.udp.SetReadBuffer(bytes)
}

func (c *udpSysConn) SetWriteBuffer(bytes int) error {
	return c.udp.SetWriteBuffer(bytes)
}

func (c *udpSysConn) SyscallConn() (syscall.RawConn, error) {
	return c.udp.SyscallConn()
}

type interConn struct {
	// GFW-knocker: quic.Stream is a struct containing a sync.Mutex, so it must be
	// held by pointer -- copying it would duplicate the lock.
	stream *quic.Stream
	local  net.Addr
	remote net.Addr
}

func (c *interConn) Read(b []byte) (int, error) {
	return c.stream.Read(b)
}

func (c *interConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	mb = buf.Compact(mb)
	mb, err := buf.WriteMultiBuffer(c, mb)
	buf.ReleaseMulti(mb)
	return err
}

func (c *interConn) Write(b []byte) (int, error) {
	return c.stream.Write(b)
}

// Close ends both directions. stream.Close alone only sends FIN: quic-go keeps
// the stream, and any data still arriving on it, until its read side has
// returned EOF or been cancelled, and a Read blocked in another goroutine would
// stay blocked. CancelRead releases the read side and tells the peer to stop
// sending (as the hysteria transport does).
func (c *interConn) Close() error {
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func (c *interConn) LocalAddr() net.Addr {
	return c.local
}

func (c *interConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *interConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *interConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *interConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}
