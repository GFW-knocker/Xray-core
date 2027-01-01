package udphop

import (
	"context"
	"crypto/rand"
	goerrors "errors"
	"io"
	mrand "math/rand"
	stdnet "net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/crypto"
	xctx "github.com/GFW-knocker/Xray-core/common/ctx"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

var pool = sync.Pool{
	New: func() any {
		return make([]byte, internet.UDPSize)
	},
}

type packet struct {
	p    []byte
	addr net.Addr
	err  error
}

// packetLocalKeep is how long a port that packet_local stopped sending from
// keeps receiving after its last datagram arrived. Servers differ in where
// they answer a client that moves: a QUIC server keeps sending to the address
// it already uses (often the very first port), WireGuard follows the newest
// one. So a retired port is closed only once it is both retired and idle, and
// the port that received last is kept however long the connection is quiet.
const packetLocalKeep = 10 * time.Second

// packetLocalSweep is how often retired ports are looked at while nothing is
// sent. Sending looks at them too, at every new port.
const packetLocalSweep = 5 * time.Second

// packetLocalResends is how many times in a row the last datagram is sent again
// while nothing arrives. The wait doubles every time.
const packetLocalResends = 4

// sockState is what the receive loop of one socket shares with the hopper.
type sockState struct {
	lastRx  atomic.Int64 // unix nanos of the last datagram received
	closing atomic.Bool  // closed on purpose, so its read error is not news
}

// retiredSock is a packet_local port that no longer sends but still receives.
type retiredSock struct {
	conn net.PacketConn
	st   *sockState
	at   time.Time
}

type udpHopConn struct {
	ctx    context.Context
	cancel context.CancelFunc
	dialer *internet.MaskDialer
	local  bool
	remote bool

	intervalMin int64
	intervalMax int64
	remoteIPs   []netip.Prefix
	remotePorts []uint32

	// packet_local: a fresh local port every packetsMin..packetsMax datagrams
	packetLocal bool
	packetsMin  int64
	packetsMax  int64
	sent        int64 // datagrams sent from cur (guarded by mu)
	limit       int64 // when cur is retired (guarded by mu)
	recvMin     int64 // 0: datagrams received do not count
	recvMax     int64
	received    atomic.Int64 // datagrams received on any port since the last new one
	recvLimit   int64        // when that retires cur (guarded by mu)

	// Whether a datagram was answered goes by counting, not by the clock: an
	// answer to the one before may arrive in the same clock tick.
	resendMin   time.Duration // 0: nothing is sent again
	resendMax   time.Duration
	rxCount     atomic.Int64 // datagrams received on any port, ever
	last        []byte       // the last datagram sent (guarded by mu)
	lastAt      time.Time    // when it was sent, again or not (guarded by mu)
	lastRx      int64        // rxCount when it was sent first (guarded by mu)
	resentRx    int64        // rxCount when one was last sent again (guarded by mu)
	resends     int          // times in a row without an answer (guarded by mu)
	resendTimer *time.Timer  // runs while resendArmed
	resendArmed bool         // guarded by mu

	curSt   *sockState
	retired []retiredSock
	closed  bool // Close was called (guarded by mu)

	deadline      time.Time
	readDeadline  time.Time
	writeDeadline time.Time

	dest      net.Destination // what the first port was dialed to
	pre       net.PacketConn
	cur       net.PacketConn
	addr      *net.UDPAddr
	readCh    chan packet
	closeOnce sync.Once
	wg        sync.WaitGroup
	mu        sync.RWMutex
}

func NewUDPHopConn(ctx context.Context, c *Config, dest *net.Destination, dialer *internet.MaskDialer) (net.PacketConn, error) {
	if c.IntervalMin < 5 || c.IntervalMax < 5 {
		return nil, errors.New("invalid interval")
	}
	if c.PacketLocal {
		if c.Local {
			return nil, errors.New("packetLocal and intervalLocal cannot be combined")
		}
		if c.PacketsMin < 1 || c.PacketsMax < c.PacketsMin {
			return nil, errors.New("invalid packets range")
		}
		if c.PacketsReceivedMin < 0 || c.PacketsReceivedMax < c.PacketsReceivedMin {
			return nil, errors.New("invalid received packets range")
		}
		if c.ResendAfterMin < 0 || c.ResendAfterMax < c.ResendAfterMin {
			return nil, errors.New("invalid resend range")
		}
	}
	remoteIPs := make([]netip.Prefix, 0, len(c.RemoteIPs))
	for _, ip := range c.RemoteIPs {
		remoteIPs = append(remoteIPs, netip.MustParsePrefix(ip))
	}
	remotePorts := c.RemotePorts
	if c.Remote || c.RemoteOnce {
		if len(remoteIPs) > 0 {
			dest.Address = net.IPAddress(randPrefix(remoteIPs[mrand.Intn(len(remoteIPs))]))
		}
		if len(remotePorts) > 0 {
			dest.Port = net.Port(remotePorts[mrand.Intn(len(remotePorts))])
		}
	}
	cur, remoteAddr, err := dialer.DialUDP(ctx, *dest)
	if err != nil {
		return nil, err
	}
	addr := remoteAddr.(*net.UDPAddr)
	connCtx, cancel := xctx.ContextWithParents(context.WithoutCancel(ctx), dialer.Owner())
	client := &udpHopConn{
		ctx:    connCtx,
		cancel: cancel,
		dialer: dialer,
		local:  c.Local,
		remote: c.Remote,

		intervalMin: c.IntervalMin,
		intervalMax: c.IntervalMax,
		remoteIPs:   remoteIPs,
		remotePorts: remotePorts,

		packetLocal: c.PacketLocal,
		packetsMin:  c.PacketsMin,
		packetsMax:  c.PacketsMax,
		recvMin:     c.PacketsReceivedMin,
		recvMax:     c.PacketsReceivedMax,
		resendMin:   time.Duration(c.ResendAfterMin) * time.Millisecond,
		resendMax:   time.Duration(c.ResendAfterMax) * time.Millisecond,
		curSt:       &sockState{},

		dest:   *dest,
		cur:    cur,
		addr:   addr,
		readCh: make(chan packet),
	}
	if client.packetLocal {
		client.renewAllowance()
		if client.resendMin > 0 {
			client.resendTimer = time.NewTimer(time.Hour)
			client.resendTimer.Stop()
		}
	}
	go client.run()
	client.wg.Add(1)
	go client.recv(client.cur, client.curSt)
	return client, nil
}

func (c *udpHopConn) run() {
	ticker := time.NewTicker(time.Second * time.Duration(crypto.RandBetween(c.intervalMin, c.intervalMax+1)))
	defer ticker.Stop()
	var sweep <-chan time.Time
	if c.packetLocal {
		sweeper := time.NewTicker(packetLocalSweep)
		defer sweeper.Stop()
		sweep = sweeper.C
	}
	var resend <-chan time.Time
	if c.resendTimer != nil {
		defer c.resendTimer.Stop()
		resend = c.resendTimer.C
	}
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-sweep:
			c.mu.Lock()
			c.sweepLocked(now)
			c.mu.Unlock()
		case <-resend:
			c.resendLast()
		case <-ticker.C:
			ticker.Reset(time.Second * time.Duration(crypto.RandBetween(c.intervalMin, c.intervalMax+1)))
			c.hop()
		}
	}
}

// nextDest is where a new port is dialed to: the address the first one got, so
// that a domain is not resolved again. Through another outbound (dialerProxy)
// there is no address, only the destination that outbound was given.
func (c *udpHopConn) nextDest() net.Destination {
	next := net.UDPDestination(net.IPAddress(c.addr.IP), net.Port(c.addr.Port))
	if c.addr.IP.IsUnspecified() {
		next.Address = c.dest.Address
	}
	if next.Port == 0 {
		next.Port = c.dest.Port
	}
	return next
}

func (c *udpHopConn) hop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ctx.Err() != nil {
		return
	}
	oldIP := c.addr.IP
	oldPort := c.addr.Port
	if c.remote {
		if len(c.remoteIPs) > 0 {
			c.addr.IP = randPrefix(c.remoteIPs[mrand.Intn(len(c.remoteIPs))])
		}
		if len(c.remotePorts) > 0 {
			c.addr.Port = int(c.remotePorts[mrand.Intn(len(c.remotePorts))])
		}
	}
	if c.local {
		conn, _, err := c.dialer.DialUDP(c.ctx, c.nextDest())
		if err != nil {
			c.addr.IP = oldIP
			c.addr.Port = oldPort
			errors.LogErrorInner(context.Background(), err, "hop err")
			return
		}
		if c.ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		conn.SetDeadline(c.deadline)
		conn.SetReadDeadline(c.readDeadline)
		conn.SetWriteDeadline(c.writeDeadline)
		if c.pre != nil {
			_ = c.pre.Close()
		}
		c.pre = c.cur
		c.cur = conn
		c.curSt = &sockState{}
		c.wg.Add(1)
		go c.recv(c.cur, c.curSt)
	}
}

// renewAllowance starts counting anew for the port that is sent from next.
// Called with mu held.
func (c *udpHopConn) renewAllowance() {
	c.sent = 0
	c.limit = crypto.RandBetween(c.packetsMin, c.packetsMax+1)
	if c.recvMin > 0 {
		c.received.Store(0)
		c.recvLimit = crypto.RandBetween(c.recvMin, c.recvMax+1)
	}
}

// spentLocked reports whether the current port has had its allowance. What was
// received counts on every port together: replies reach a new port only a round
// trip after it was first used. Called with mu held.
func (c *udpHopConn) spentLocked() bool {
	return c.sent >= c.limit || c.recvMin > 0 && c.received.Load() >= c.recvLimit
}

// rotateLocked is packet_local's hop: send from a new local port from now on,
// keep the old one receiving, and close the retired ports that went quiet.
// Called with mu held.
func (c *udpHopConn) rotateLocked() {
	// whatever happens, wait another full allowance before the next attempt
	c.renewAllowance()

	conn, _, err := c.dialer.DialUDP(c.ctx, c.nextDest())
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "hop err")
		return
	}
	if c.ctx.Err() != nil {
		// closed while dialing: Close is waiting for mu and closes what is in use
		_ = conn.Close()
		return
	}
	conn.SetDeadline(c.deadline)
	conn.SetReadDeadline(c.readDeadline)
	conn.SetWriteDeadline(c.writeDeadline)

	now := time.Now()
	c.retired = append(c.retired, retiredSock{conn: c.cur, st: c.curSt, at: now})
	c.cur = conn
	c.curSt = &sockState{}
	c.wg.Add(1)
	go c.recv(c.cur, c.curSt)
	c.sweepLocked(now)
}

// sweepLocked closes the retired ports that went quiet, except the one that
// received last: the server may still be answering there. Called with mu held.
func (c *udpHopConn) sweepLocked(now time.Time) {
	last := c.curSt
	for _, r := range c.retired {
		if r.st.lastRx.Load() > last.lastRx.Load() {
			last = r.st
		}
	}
	kept := c.retired[:0]
	for _, r := range c.retired {
		if r.st != last && now.Sub(r.at) > packetLocalKeep && now.Sub(time.Unix(0, r.st.lastRx.Load())) > packetLocalKeep {
			r.st.closing.Store(true)
			_ = r.conn.Close()
			continue
		}
		kept = append(kept, r)
	}
	clear(c.retired[len(kept):])
	c.retired = kept
}

func (c *udpHopConn) recv(conn net.PacketConn, st *sockState) {
	defer c.wg.Done()

	for {
		p := pool.Get().([]byte)
		n, addr, err := conn.ReadFrom(p)
		if err == nil {
			st.lastRx.Store(time.Now().UnixNano())
			c.rxCount.Add(1)
			if c.recvMin > 0 {
				c.received.Add(1)
			}
		}
		if err != nil {
			pool.Put(p[:cap(p)])
			if c.ctx.Err() != nil || st.closing.Load() || goerrors.Is(err, stdnet.ErrClosed) {
				return
			}
			var netErr net.Error
			if goerrors.As(err, &netErr) && netErr.Timeout() {
				select {
				case c.readCh <- packet{err: err}:
				case <-c.ctx.Done():
					return
				}
				continue
			}
			errors.LogErrorInner(context.Background(), err, "recv err")
			return
		}
		select {
		case c.readCh <- packet{p: p[:n], addr: addr}:
		case <-c.ctx.Done():
			pool.Put(p[:cap(p)])
			return
		}
	}
}

func (c *udpHopConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	packet, ok := <-c.readCh
	if ok {
		if packet.p != nil {
			n = copy(p, packet.p)
			pool.Put(packet.p[:cap(packet.p)])
		}
		return n, packet.addr, packet.err
	}
	return 0, nil, io.ErrClosedPipe
}

func (c *udpHopConn) WriteTo(p []byte, addr net.Addr) (n int, err error) {
	if c.packetLocal {
		return c.writePacketLocal(p)
	}
	c.mu.RLock()
	conn, remote := c.cur, *c.addr
	c.mu.RUnlock()
	_, err = conn.WriteTo(p, &remote)
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "send err")
		return 0, err
	}
	return len(p), nil
}

// writePacketLocal moves to a new port once the allowance of the current one is
// spent, and counts what is sent from it. The send itself runs outside the
// lock: a retired port is never closed right away, so the socket stays valid.
func (c *udpHopConn) writePacketLocal(p []byte) (int, error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return 0, io.ErrClosedPipe
	}
	// Once the owner is gone there are no new ports, but what is still sent, a
	// QUIC CONNECTION_CLOSE above all, goes out from the last one.
	if c.spentLocked() && c.ctx.Err() == nil {
		c.rotateLocked()
	}
	c.sent++
	conn := c.cur
	dst := *c.addr // intervalRemote may change c.addr meanwhile
	if c.resendTimer != nil {
		c.last = append(c.last[:0], p...)
		c.lastAt = time.Now()
		c.lastRx = c.rxCount.Load()
		if !c.resendArmed {
			c.resendArmed = true
			c.resendTimer.Reset(c.resendWait(0))
		}
	}
	c.mu.Unlock()

	if _, err := conn.WriteTo(p, &dst); err != nil {
		errors.LogErrorInner(context.Background(), err, "send err")
		return 0, err
	}
	return len(p), nil
}

// resendWait is how long to wait for an answer after n resends in a row.
func (c *udpHopConn) resendWait(n int) time.Duration {
	return time.Duration(crypto.RandBetween(int64(c.resendMin), int64(c.resendMax)+1)) << n
}

// resendLast runs when resendTimer fires: it sends the last datagram again from
// a new port if nothing has arrived since, and otherwise lets the timer rest
// until the next write. The datagram is repeated as it is, so this is for
// protocols that discard duplicates, as QUIC and WireGuard do.
func (c *udpHopConn) resendLast() {
	c.mu.Lock()
	c.resendArmed = false
	if c.closed || c.ctx.Err() != nil {
		c.mu.Unlock()
		return
	}
	rx := c.rxCount.Load()
	if rx != c.resentRx {
		c.resends = 0
	}
	if rx != c.lastRx || c.resends >= packetLocalResends {
		c.mu.Unlock()
		return
	}
	c.resendArmed = true
	now := time.Now()
	// The timer may have been set by an earlier write than the last one.
	if wait := c.resendWait(c.resends) - now.Sub(c.lastAt); wait > 0 {
		c.resendTimer.Reset(wait)
		c.mu.Unlock()
		return
	}
	c.resends++
	c.resentRx = rx
	c.lastAt = now
	c.resendTimer.Reset(c.resendWait(c.resends))
	c.rotateLocked()
	c.sent++
	conn, dst, p := c.cur, *c.addr, append([]byte(nil), c.last...)
	c.mu.Unlock()

	if _, err := conn.WriteTo(p, &dst); err != nil {
		errors.LogErrorInner(context.Background(), err, "resend err")
	}
}

func (c *udpHopConn) Close() error {
	c.closeOnce.Do(func() {
		// A hop may be waiting for the dial context while holding mu.
		c.cancel()
		c.mu.Lock()
		pre, cur, retired := c.pre, c.cur, c.retired
		c.retired = nil
		c.closed = true
		c.mu.Unlock()
		for _, r := range retired {
			_ = r.conn.Close()
		}
		if pre != nil {
			_ = pre.Close()
		}
		_ = cur.Close()
		c.wg.Wait()
		close(c.readCh)
	})
	return nil
}

func (c *udpHopConn) LocalAddr() net.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cur.LocalAddr()
}

func (c *udpHopConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	if c.pre != nil {
		_ = c.pre.SetDeadline(t)
	}
	for _, r := range c.retired {
		_ = r.conn.SetDeadline(t)
	}
	return c.cur.SetDeadline(t)
}

func (c *udpHopConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = t
	if c.pre != nil {
		_ = c.pre.SetReadDeadline(t)
	}
	for _, r := range c.retired {
		_ = r.conn.SetReadDeadline(t)
	}
	return c.cur.SetReadDeadline(t)
}

func (c *udpHopConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = t
	if c.pre != nil {
		_ = c.pre.SetWriteDeadline(t)
	}
	for _, r := range c.retired {
		_ = r.conn.SetWriteDeadline(t)
	}
	return c.cur.SetWriteDeadline(t)
}

func randPrefix(p netip.Prefix) []byte {
	if p.IsSingleIP() {
		return p.Addr().AsSlice()
	}
	b := p.Addr().AsSlice()
	prefix := p.Bits()
	var new [16]byte
	common.Must2(rand.Read(new[:len(b)]))
	i := prefix / 8
	j := prefix % 8
	if i+1 < len(b) {
		copy(b[i+1:], new[i+1:])
	}
	mask := byte(0xff << (8 - j))
	b[i] = (b[i] & mask) | (new[i] &^ mask)
	return b
}
