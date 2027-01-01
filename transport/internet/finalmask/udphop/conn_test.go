package udphop

import (
	"context"
	gonet "net"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

// loopbackDialer opens a real UDP socket per dial, as the FinalMask dialer
// would, aimed at server.
func loopbackDialer(t *testing.T, server *gonet.UDPAddr) (*internet.MaskDialer, *int) {
	t.Helper()
	dials := 0
	return &internet.MaskDialer{
		DialUDP: func(ctx context.Context, _ net.Destination) (net.PacketConn, net.Addr, error) {
			if err := ctx.Err(); err != nil {
				return nil, nil, err
			}
			c, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
			if err != nil {
				return nil, nil, err
			}
			dials++
			return c, server, nil
		},
	}, &dials
}

func newPacketLocal(t *testing.T, server *gonet.UDPConn, n int64) (*udpHopConn, *int) {
	t.Helper()
	addr := server.LocalAddr().(*gonet.UDPAddr)
	dialer, dials := loopbackDialer(t, addr)
	dest := net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	pc, err := NewUDPHopConn(t.Context(), &Config{PacketLocal: true, PacketsMin: n, PacketsMax: n, IntervalMin: 30, IntervalMax: 30}, &dest, dialer)
	if err != nil {
		t.Fatal(err)
	}
	return pc.(*udpHopConn), dials
}

func listenServer(t *testing.T) *gonet.UDPConn {
	t.Helper()
	s, err := gonet.ListenUDP("udp", &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// readFrom reads one datagram on the server and returns its source port.
func readFrom(t *testing.T, s *gonet.UDPConn) (byte, *gonet.UDPAddr) {
	t.Helper()
	buf := make([]byte, 64)
	s.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := s.ReadFromUDP(buf)
	if err != nil || n != 1 {
		t.Fatalf("server read: n=%d err=%v", n, err)
	}
	return buf[0], from
}

func TestPacketLocalRotatesEveryN(t *testing.T) {
	server := listenServer(t)
	c, dials := newPacketLocal(t, server, 3)
	defer c.Close()

	var ports []int
	for i := 0; i < 10; i++ {
		if _, err := c.WriteTo([]byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
		b, from := readFrom(t, server)
		if int(b) != i {
			t.Fatalf("datagram %d arrived as %d", i, b)
		}
		ports = append(ports, from.Port)
	}
	// 3, 3, 3, 1 datagrams on four ports, in order
	for i, p := range ports {
		if p != ports[i/3*3] {
			t.Fatalf("datagram %d left from port %d, want the port of datagram %d (%d): %v", i, p, i/3*3, ports[i/3*3], ports)
		}
	}
	for g := 1; g < 4; g++ {
		if ports[g*3] == ports[(g-1)*3] {
			t.Fatalf("no new port for datagram %d: %v", g*3, ports)
		}
	}
	if *dials != 4 {
		t.Fatalf("dialed %d sockets, want 4", *dials)
	}
}

// A retired port must keep receiving: a QUIC server keeps answering the first
// port, WireGuard answers the newest one.
func TestPacketLocalRetiredPortsStillReceive(t *testing.T) {
	server := listenServer(t)
	c, _ := newPacketLocal(t, server, 2)
	defer c.Close()

	var first, last *gonet.UDPAddr
	for i := 0; i < 7; i++ {
		if _, err := c.WriteTo([]byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
		_, from := readFrom(t, server)
		if first == nil {
			first = from
		}
		last = from
	}
	if first.Port == last.Port {
		t.Fatal("never rotated")
	}

	for _, to := range []*gonet.UDPAddr{first, last} {
		if _, err := server.WriteToUDP([]byte{0xAB}, to); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := c.ReadFrom(buf)
		if err != nil || n != 1 || buf[0] != 0xAB {
			t.Fatalf("reply to port %d: n=%d err=%v", to.Port, n, err)
		}
	}
	c.SetReadDeadline(time.Time{})
}

func TestPacketLocalClose(t *testing.T) {
	server := listenServer(t)
	c, _ := newPacketLocal(t, server, 1)
	for i := 0; i < 5; i++ {
		if _, err := c.WriteTo([]byte{byte(i)}, nil); err != nil {
			t.Fatal(err)
		}
		readFrom(t, server)
	}
	done := make(chan error, 1)
	go func() { done <- c.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close hung")
	}
	if len(c.retired) != 0 {
		t.Fatalf("%d retired sockets left after Close", len(c.retired))
	}
	if _, err := c.WriteTo([]byte{9}, nil); err == nil {
		t.Fatal("write after Close succeeded")
	}
}

func TestPacketLocalConfigChecks(t *testing.T) {
	server := listenServer(t)
	addr := server.LocalAddr().(*gonet.UDPAddr)
	dialer, _ := loopbackDialer(t, addr)
	dest := net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	for _, c := range []*Config{
		{PacketLocal: true, Local: true, PacketsMin: 8, PacketsMax: 8, IntervalMin: 30, IntervalMax: 30},
		{PacketLocal: true, PacketsMin: 0, PacketsMax: 8, IntervalMin: 30, IntervalMax: 30},
		{PacketLocal: true, PacketsMin: 9, PacketsMax: 8, IntervalMin: 30, IntervalMax: 30},
	} {
		if pc, err := NewUDPHopConn(t.Context(), c, &dest, dialer); err == nil {
			pc.Close()
			t.Errorf("%+v: accepted", c)
		}
	}
}

// The request that opened a shared connection ends long before the connection:
// rotation has to go on, until the outbound that owns it is gone. What is
// still sent then (a QUIC CONNECTION_CLOSE) leaves from the last port.
func TestPacketLocalOutlivesItsRequest(t *testing.T) {
	server := listenServer(t)
	addr := server.LocalAddr().(*gonet.UDPAddr)
	dialer, dials := loopbackDialer(t, addr)
	owner, closeOwner := context.WithCancel(t.Context())
	dialer.OwnerCtx = owner
	request, endRequest := context.WithCancel(t.Context())
	dest := net.UDPDestination(net.IPAddress(addr.IP), net.Port(addr.Port))
	c, err := NewUDPHopConn(request, &Config{PacketLocal: true, PacketsMin: 2, PacketsMax: 2, IntervalMin: 30, IntervalMax: 30}, &dest, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	send := func() int {
		t.Helper()
		if _, err := c.WriteTo([]byte{1}, nil); err != nil {
			t.Fatal(err)
		}
		_, from := readFrom(t, server)
		return from.Port
	}

	first := send()
	endRequest()
	send()
	if last := send(); last == first || *dials != 2 {
		t.Fatalf("no rotation after the request ended: port %d then %d, %d dials", first, last, *dials)
	}
	send()
	closeOwner()
	<-c.(*udpHopConn).ctx.Done()
	last := send()
	if again := send(); again != last || *dials != 2 {
		t.Fatalf("rotated without an owner: port %d then %d, %d dials", last, again, *dials)
	}
}

// Through another outbound the first dial reports no address (0.0.0.0:0). The
// following ones still have to name the server.
func TestPacketLocalThroughAnotherOutbound(t *testing.T) {
	server := listenServer(t)
	dialer, _ := loopbackDialer(t, server.LocalAddr().(*gonet.UDPAddr))
	socket := dialer.DialUDP
	var asked []net.Destination
	dialer.DialUDP = func(ctx context.Context, dest net.Destination) (net.PacketConn, net.Addr, error) {
		asked = append(asked, dest)
		conn, _, err := socket(ctx, dest)
		return conn, &gonet.UDPAddr{IP: gonet.IPv4zero}, err
	}
	want := net.UDPDestination(net.DomainAddress("server.example"), 443)
	dest := want
	pc, err := NewUDPHopConn(t.Context(), &Config{PacketLocal: true, PacketsMin: 1, PacketsMax: 1, IntervalMin: 30, IntervalMax: 30}, &dest, dialer)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	for i := 0; i < 4; i++ {
		pc.WriteTo([]byte{1}, nil) // the address is the outbound's business, only the dials count here
	}
	if len(asked) != 4 {
		t.Fatalf("%d dials, want 4", len(asked))
	}
	for i, got := range asked {
		if got != want {
			t.Errorf("dial %d went to %v, want %v", i, got, want)
		}
	}
}

// memPort is a local port without a socket, for tests on a fake clock.
type memPort struct {
	net.PacketConn // nil: only what is below gets called
	in             chan byte
	closed         chan struct{}
	sent           []memSent
}

type memSent struct {
	b  byte
	at time.Time
}

func (p *memPort) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case v := <-p.in:
		b[0] = v
		return 1, &gonet.UDPAddr{}, nil
	case <-p.closed:
		return 0, nil, gonet.ErrClosed
	}
}

func (p *memPort) WriteTo(b []byte, _ net.Addr) (int, error) {
	p.sent = append(p.sent, memSent{b[0], time.Now()})
	return len(b), nil
}

func (p *memPort) Close() error                     { close(p.closed); return nil }
func (p *memPort) SetDeadline(time.Time) error      { return nil }
func (p *memPort) SetReadDeadline(time.Time) error  { return nil }
func (p *memPort) SetWriteDeadline(time.Time) error { return nil }

// memHop is a packet_local connection on memPorts. ports grows by one with
// every port that is opened.
func memHop(t *testing.T, c *Config) (hop *udpHopConn, ports *[]*memPort) {
	t.Helper()
	ports = new([]*memPort)
	dialer := &internet.MaskDialer{
		DialUDP: func(context.Context, net.Destination) (net.PacketConn, net.Addr, error) {
			p := &memPort{in: make(chan byte), closed: make(chan struct{})}
			*ports = append(*ports, p)
			return p, &gonet.UDPAddr{IP: gonet.IPv4(127, 0, 0, 1), Port: 1}, nil
		},
	}
	c.PacketLocal, c.IntervalMin, c.IntervalMax = true, 30, 30
	dest := net.UDPDestination(net.LocalHostIP, 1)
	pc, err := NewUDPHopConn(t.Context(), c, &dest, dialer)
	if err != nil {
		t.Fatal(err)
	}
	return pc.(*udpHopConn), ports
}

func send(t *testing.T, c *udpHopConn) {
	t.Helper()
	if _, err := c.WriteTo([]byte{1}, nil); err != nil {
		t.Fatal(err)
	}
}

func receive(t *testing.T, c *udpHopConn, p *memPort) {
	t.Helper()
	p.in <- 2
	if n, _, err := c.ReadFrom(make([]byte, 8)); n != 1 || err != nil {
		t.Fatalf("read: n=%d err=%v", n, err)
	}
}

// openPorts lists which ports, by order of opening, are not closed.
func openPorts(ports []*memPort) (open []int) {
	for i, p := range ports {
		select {
		case <-p.closed:
		default:
			open = append(open, i)
		}
	}
	return
}

// Datagrams received count on all ports together, and what is sent next leaves
// from a new port once they reach the limit.
func TestPacketLocalReceivedLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100, PacketsReceivedMin: 4, PacketsReceivedMax: 4})
		defer c.Close()

		send(t, c)
		for range 3 {
			receive(t, c, (*ports)[0])
		}
		send(t, c)
		if len(*ports) != 1 {
			t.Fatalf("%d ports after 3 received, want 1", len(*ports))
		}
		receive(t, c, (*ports)[0])
		if len(*ports) != 1 {
			t.Fatal("receiving alone opened a port")
		}
		send(t, c)
		if len(*ports) != 2 {
			t.Fatalf("%d ports after 4 received, want 2", len(*ports))
		}
		// the count starts anew, and the older port still adds to it
		receive(t, c, (*ports)[0])
		receive(t, c, (*ports)[1])
		receive(t, c, (*ports)[0])
		send(t, c)
		if len(*ports) != 2 {
			t.Fatalf("%d ports after 3 more received, want 2", len(*ports))
		}
		receive(t, c, (*ports)[1])
		send(t, c)
		if len(*ports) != 3 {
			t.Fatalf("%d ports after 4 more received, want 3", len(*ports))
		}
	})
}

// The limit on what is sent still applies beside it.
func TestPacketLocalReceivedLimitKeepsSentLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 2, PacketsMax: 2, PacketsReceivedMin: 4, PacketsReceivedMax: 4})
		defer c.Close()
		for range 5 {
			send(t, c)
		}
		if len(*ports) != 3 {
			t.Fatalf("%d ports for 5 datagrams, want 3", len(*ports))
		}
	})
}

func TestPacketLocalReceivedLimitOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100})
		defer c.Close()
		for range 50 {
			receive(t, c, (*ports)[0])
			send(t, c)
		}
		if len(*ports) != 1 {
			t.Fatalf("%d ports without a received limit, want 1", len(*ports))
		}
	})
}

// Quiet ports are closed while nothing is sent, but not the current one, nor
// the one that received last.
func TestPacketLocalIdleSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 1, PacketsMax: 1})
		defer c.Close()
		for range 6 {
			send(t, c)
		}
		for _, i := range []int{4, 0, 2} {
			receive(t, c, (*ports)[i])
			time.Sleep(time.Millisecond)
		}
		time.Sleep(packetLocalKeep - time.Second)
		synctest.Wait()
		if got := openPorts(*ports); len(got) != 6 {
			t.Fatalf("open before the keep time: %v, want all 6", got)
		}
		time.Sleep(time.Second + packetLocalSweep)
		synctest.Wait()
		if got := openPorts(*ports); !slices.Equal(got, []int{2, 5}) {
			t.Fatalf("open after a quiet time: %v, want [2 5]", got)
		}
		time.Sleep(10 * packetLocalKeep)
		receive(t, c, (*ports)[2])

		// once the current port has the last word, the other one goes too
		receive(t, c, (*ports)[5])
		time.Sleep(packetLocalKeep + 2*packetLocalSweep)
		synctest.Wait()
		if got := openPorts(*ports); !slices.Equal(got, []int{5}) {
			t.Fatalf("open in the end: %v, want [5]", got)
		}
	})
}

func sendByte(t *testing.T, c *udpHopConn, b byte) {
	t.Helper()
	if _, err := c.WriteTo([]byte{b}, nil); err != nil {
		t.Fatal(err)
	}
}

// wire lists what left each port and when, in milliseconds from start.
func wire(ports []*memPort, start time.Time) (out [][3]int) {
	for i, p := range ports {
		for _, s := range p.sent {
			out = append(out, [3]int{i, int(s.b), int(s.at.Sub(start).Milliseconds())})
		}
	}
	return
}

// With no answer, the last datagram leaves again from a new port each time, at
// doubling distances, and then no more.
func TestPacketLocalResendsInSilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100, ResendAfterMin: 300, ResendAfterMax: 300})
		defer c.Close()
		start := time.Now()
		sendByte(t, c, 7)
		time.Sleep(100 * time.Millisecond)
		sendByte(t, c, 8)
		time.Sleep(time.Minute)
		synctest.Wait()
		want := [][3]int{{0, 7, 0}, {0, 8, 100}, {1, 8, 400}, {2, 8, 1000}, {3, 8, 2200}, {4, 8, 4600}}
		if got := wire(*ports, start); !slices.Equal(got, want) {
			t.Fatalf("port, datagram, ms: got %v, want %v", got, want)
		}

		// still nothing received: a write alone does not start it over
		sendByte(t, c, 9)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(*ports) != 5 {
			t.Fatalf("%d ports after another write in the same silence, want 5", len(*ports))
		}

		// an answer does
		receive(t, c, (*ports)[4])
		sendByte(t, c, 10)
		time.Sleep(310 * time.Millisecond)
		synctest.Wait()
		if len(*ports) != 6 || len((*ports)[5].sent) != 1 || (*ports)[5].sent[0].b != 10 {
			t.Fatalf("no resend after an answer and a new write: %v", wire(*ports, start))
		}
	})
}

// What arrived before a write, even in the same instant, is no answer to it.
// What arrives after it is.
func TestPacketLocalResendAnswered(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100, ResendAfterMin: 300, ResendAfterMax: 300})
		defer c.Close()
		for range 20 {
			sendByte(t, c, 1)
			time.Sleep(200 * time.Millisecond)
			receive(t, c, (*ports)[0])
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(*ports) != 1 {
			t.Fatalf("%d ports though every write was answered, want 1", len(*ports))
		}

		receive(t, c, (*ports)[0])
		sendByte(t, c, 2) // no time has passed
		time.Sleep(310 * time.Millisecond)
		synctest.Wait()
		if len(*ports) != 2 {
			t.Fatalf("%d ports, want a resend from a second one", len(*ports))
		}
		receive(t, c, (*ports)[1])
		time.Sleep(time.Minute)
		synctest.Wait()
		if n := len((*ports)[1].sent); len(*ports) != 2 || n != 1 {
			t.Fatalf("sent again after the answer: %d ports, %d datagrams on the second", len(*ports), n)
		}
	})
}

func TestPacketLocalResendOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100})
		defer c.Close()
		sendByte(t, c, 1)
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(*ports) != 1 || len((*ports)[0].sent) != 1 {
			t.Fatalf("sent again without being asked to: %d ports", len(*ports))
		}
	})
}

func TestPacketLocalResendStopsAtClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, ports := memHop(t, &Config{PacketsMin: 100, PacketsMax: 100, ResendAfterMin: 300, ResendAfterMax: 300})
		sendByte(t, c, 1)
		c.Close()
		time.Sleep(time.Minute)
		synctest.Wait()
		if len(*ports) != 1 {
			t.Fatalf("%d ports after Close, want 1", len(*ports))
		}
	})
}
