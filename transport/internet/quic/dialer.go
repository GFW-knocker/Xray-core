package quic

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/quicdial"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
	"github.com/GFW-knocker/quic-go"
)

type connectionContext struct {
	rawConn net.PacketConn
	// tr owns the goroutines reading and writing rawConn; it is closed together
	// with rawConn so a dead connection leaves nothing running behind it.
	tr *quic.Transport
	// GFW-knocker: quic.Conn is a struct containing a sync.Mutex and atomics, so it
	// must be held by pointer -- copying it would duplicate the lock.
	conn *quic.Conn
}

var (
	errConnectionClosed = errors.New("connection closed")
	errDialerClosed     = errors.New("quic dialer closed")
)

func (c *connectionContext) openStream(destAddr net.Addr) (*interConn, error) {
	if !isActive(c.conn) {
		return nil, errConnectionClosed
	}

	stream, err := c.conn.OpenStream()
	if err != nil {
		return nil, err
	}

	conn := &interConn{
		stream: stream,
		local:  c.conn.LocalAddr(),
		remote: destAddr,
	}

	return conn, nil
}

// close tears the connection down. The socket goes before the transport:
// Transport.Close waits for its read loop, and a closed socket is what makes
// that loop return at once.
func (c *connectionContext) close() {
	if err := c.conn.CloseWithError(0, ""); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to close connection")
	}
	if err := c.rawConn.Close(); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to close raw connection")
	}
	if err := c.tr.Close(); err != nil {
		errors.LogInfoInner(context.Background(), err, "failed to close quic transport")
	}
}

// cleanupInterval is how often a dialer looks for dead connections.
const cleanupInterval = time.Minute

// destConnections is the state kept for one destination.
type destConnections struct {
	// dialing is a one-slot semaphore held across a handshake to this
	// destination, so concurrent requests share one new connection instead of
	// each dialing their own. Unlike a mutex, a waiter can give up on its ctx.
	dialing chan struct{}
	// conns is guarded by dialer.access.
	conns []*connectionContext
	// quicVersion remembers which quicdial attempt last connected, so the
	// v2->v1 fallback is not re-paid on every dial.
	quicVersion atomic.Int32
}

// dialer keeps the QUIC connections of one outbound and closes them with it.
//
// Lock order: a destination's dialing slot, then access. access is only held
// for map and slice work, never across network I/O, so a slow or dead server
// holds up nothing but other dials to that same server.
type dialer struct {
	ctx      context.Context
	cancel   context.CancelFunc
	settings *internet.MemoryStreamConfig

	access sync.Mutex
	closed bool
	dests  map[net.Destination]*destConnections
}

// NewDialer creates the dialer of an outbound. ctx is the outbound's own.
func NewDialer(ctx context.Context, streamSettings *internet.MemoryStreamConfig) (internet.Dialer, error) {
	dialCtx, cancel := context.WithCancel(ctx)
	d := &dialer{
		ctx:      dialCtx,
		cancel:   cancel,
		settings: streamSettings,
		dests:    make(map[net.Destination]*destConnections),
	}
	go d.cleanLoop()
	return d, nil
}

func (s *dialer) cleanLoop() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			s.cleanConnections()
		}
	}
}

// Close implements common.Closable.
func (s *dialer) Close() error {
	s.cancel()

	s.access.Lock()
	s.closed = true
	var conns []*connectionContext
	for _, d := range s.dests {
		conns = append(conns, d.conns...)
		d.conns = nil
	}
	s.access.Unlock()

	for _, c := range conns {
		c.close()
	}
	return nil
}

func isActive(s *quic.Conn) bool {
	select {
	case <-s.Context().Done():
		return false
	default:
		return true
	}
}

// splitInactive keeps the active connections and appends the rest to dead.
func splitInactive(conns []*connectionContext, dead []*connectionContext) ([]*connectionContext, []*connectionContext) {
	active := make([]*connectionContext, 0, len(conns))
	for _, c := range conns {
		if isActive(c.conn) {
			active = append(active, c)
		} else {
			dead = append(dead, c)
		}
	}
	return active, dead
}

func closeConnections(conns []*connectionContext) {
	if len(conns) > 0 {
		errors.LogInfo(context.Background(), "closing ", len(conns), " inactive quic connection(s)")
	}
	for _, c := range conns {
		c.close()
	}
}

func (s *dialer) cleanConnections() {
	var dead []*connectionContext

	s.access.Lock()
	for _, d := range s.dests {
		d.conns, dead = splitInactive(d.conns, dead)
		if len(d.conns) == 0 {
			// drop the backing array; the entry itself stays for quicVersion
			d.conns = nil
		}
	}
	s.access.Unlock()

	// CloseWithError can wait on the connection's run loop: never under access
	closeConnections(dead)
}

// destination returns the state for dest, creating it if needed.
func (s *dialer) destination(dest net.Destination) *destConnections {
	s.access.Lock()
	defer s.access.Unlock()

	d := s.dests[dest]
	if d == nil {
		d = &destConnections{dialing: make(chan struct{}, 1)}
		s.dests[dest] = d
	}
	return d
}

// openStreamOnExisting opens a stream on an active connection to d, newest
// first, and returns nil if none can take one.
func (s *dialer) openStreamOnExisting(ctx context.Context, d *destConnections, destAddr net.Addr) *interConn {
	s.access.Lock()
	conns := append([]*connectionContext(nil), d.conns...)
	s.access.Unlock()

	for i := len(conns) - 1; i >= 0; i-- {
		conn, err := conns[i].openStream(destAddr)
		if err == nil {
			return conn
		}
		if err != errConnectionClosed {
			// typically the server's stream limit; another connection may have room
			errors.LogInfoInner(ctx, err, "failed to openStream: ")
		}
	}
	return nil
}

func (s *dialer) openConnection(ctx context.Context, destAddr net.Addr, tlsConfig *tls.Config) (stat.Connection, error) {
	dest := net.DestinationFromAddr(destAddr)
	d := s.destination(dest)

	if conn := s.openStreamOnExisting(ctx, d, destAddr); conn != nil {
		return conn, nil
	}

	select {
	case d.dialing <- struct{}{}:
	case <-ctx.Done():
		return nil, errors.New("gave up waiting for a quic connection to ", dest).Base(ctx.Err())
	case <-s.ctx.Done():
		return nil, errDialerClosed
	}
	defer func() { <-d.dialing }()

	// whoever held the slot before us may have just connected
	if conn := s.openStreamOnExisting(ctx, d, destAddr); conn != nil {
		return conn, nil
	}

	var dead []*connectionContext
	s.access.Lock()
	d.conns, dead = splitInactive(d.conns, dead)
	s.access.Unlock()
	closeConnections(dead)

	errors.LogInfo(ctx, "dialing quic to ", dest)
	cc, err := s.dialConnection(ctx, dest, destAddr, tlsConfig, &d.quicVersion)
	if err != nil {
		return nil, err
	}
	useCongestion(cc.conn, s.settings.QuicParams)

	s.access.Lock()
	closed := s.closed
	if !closed {
		d.conns = append(d.conns, cc)
	}
	s.access.Unlock()
	if closed {
		// closed while this dial was in flight, so nothing owns it now
		cc.close()
		return nil, errDialerClosed
	}

	return cc.openStream(destAddr)
}

// dialConnection opens a new QUIC connection to dest on its own socket. With
// masks in the stream settings the FinalMask dials that socket (and may, for
// instance, spread the connection over several local ports); without them it is
// a plain UDP socket, as it always was.
func (s *dialer) dialConnection(ctx context.Context, dest net.Destination, destAddr net.Addr, tlsConfig *tls.Config, quicVersion *atomic.Int32) (*connectionContext, error) {
	rawConn, err := s.settings.FinalMask.DialUDP(ctx, dest)
	if err != nil {
		return nil, errors.New("failed to dial to dest: ", err).Base(err)
	}
	pktConn, _ := internet.PacketConnFromConn(rawConn)

	quicConfig := &quic.Config{
		KeepAlivePeriod:      0,
		HandshakeIdleTimeout: 8 * time.Second,
		MaxIdleTimeout:       300 * time.Second,
	}
	// Versions is set per attempt by quicdial.Dial below, which prefers v2 and
	// falls back to v1.

	sysConn, err := wrapSysConn(pktConn, s.settings.ProtocolSettings.(*Config))
	if err != nil {
		pktConn.Close()
		return nil, err
	}
	tr := &quic.Transport{
		ConnectionIDLength: 12,
		Conn:               sysConn,
	}

	// The handshake follows the cancellation of ctx and of the outbound, so a
	// request that gives up stops it, but not ctx's values: quic-go keeps the dial context (minus its
	// cancellation) as the connection's own for as long as it lives.
	dialCtx, cancel := context.WithCancel(s.ctx)
	stop := context.AfterFunc(ctx, cancel)
	conn, err := quicdial.Dial(ctx, quicConfig, quicdial.Plain, quicVersion,
		func(cfg *quic.Config) (*quic.Conn, error) {
			return tr.Dial(dialCtx, destAddr, tlsConfig.GetTLSConfig(tls.WithDestination(dest)), cfg)
		})
	stop()
	cancel()
	if err != nil {
		sysConn.Close()
		tr.Close()
		return nil, err
	}

	return &connectionContext{
		conn:    conn,
		rawConn: sysConn,
		tr:      tr,
	}, nil
}

// Dial implements internet.Dialer.
func (s *dialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	tlsConfig := tls.ConfigFromStreamSettings(s.settings)
	if tlsConfig == nil {
		tlsConfig = &tls.Config{
			ServerName:    internalDomain,
			AllowInsecure: true,
		}
	}

	var destAddr *net.UDPAddr
	if dest.Address.Family().IsIP() {
		destAddr = &net.UDPAddr{
			IP:   dest.Address.IP(),
			Port: int(dest.Port),
		}
	} else {
		dialerIp := internet.DestIpAddress()
		if dialerIp != nil {
			destAddr = &net.UDPAddr{
				IP:   dialerIp,
				Port: int(dest.Port),
			}
			errors.LogInfo(ctx, "quic Dial use dialer dest addr: ", destAddr)
		} else {
			addr, err := net.ResolveUDPAddr("udp", dest.NetAddr())
			if err != nil {
				return nil, err
			}
			destAddr = addr
		}
	}

	return s.openConnection(ctx, destAddr, tlsConfig)
}
