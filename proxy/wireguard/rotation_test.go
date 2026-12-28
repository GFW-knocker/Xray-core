package wireguard

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/GFW-knocker/wireguard/conn"
	"github.com/GFW-knocker/wireguard/device"
	"github.com/GFW-knocker/wireguard/tun/tuntest"
	"golang.org/x/crypto/curve25519"
)

// testPath carries packets between a client and a server, and keeps what each port of the
// client has sent.
type testPath struct {
	front  *net.UDPConn
	server *net.UDPAddr

	mu       sync.Mutex
	sent     map[string][]byte // the first byte of each packet, by port
	order    []string
	backs    map[string]*net.UDPConn
	toServer func(sent int, p []byte) bool
	toClient func(p []byte) bool
}

func newTestPath(t *testing.T, server int) *testPath {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &testPath{
		front:    front,
		server:   &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server},
		sent:     make(map[string][]byte),
		backs:    make(map[string]*net.UDPConn),
		toServer: func(int, []byte) bool { return true },
		toClient: func([]byte) bool { return true },
	}
	t.Cleanup(func() {
		front.Close()
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, back := range p.backs {
			back.Close()
		}
	})
	go p.run()
	return p
}

func (p *testPath) run() {
	buf := make([]byte, 2048)
	for {
		n, from, err := p.front.ReadFromUDP(buf)
		if err != nil {
			return
		}
		key := from.String()
		p.mu.Lock()
		back := p.backs[key]
		if back == nil {
			if back, err = net.DialUDP("udp4", nil, p.server); err != nil {
				p.mu.Unlock()
				return
			}
			p.backs[key] = back
			p.order = append(p.order, key)
			go p.answer(back, from)
		}
		p.sent[key] = append(p.sent[key], buf[0])
		pass := p.toServer(len(p.sent[key]), buf[:n])
		p.mu.Unlock()
		if pass {
			back.Write(buf[:n])
		}
	}
}

func (p *testPath) answer(back *net.UDPConn, to *net.UDPAddr) {
	buf := make([]byte, 2048)
	for {
		n, err := back.Read(buf)
		if err != nil {
			return
		}
		p.mu.Lock()
		pass := p.toClient(buf[:n])
		p.mu.Unlock()
		if pass {
			p.front.WriteToUDP(buf[:n], to)
		}
	}
}

func testKeys(t *testing.T, b byte) (private, public string) {
	key := [32]byte{b, 31: 64}
	pub, err := curve25519.X25519(key[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(key[:]), hex.EncodeToString(pub)
}

type testTunnel struct {
	path           *testPath
	client, server *tuntest.ChannelTUN
	bind           *bind
	dev            *device.Device
}

func newTestTunnel(t *testing.T, limit int) *testTunnel {
	clientPrivate, clientPublic := testKeys(t, 8)
	serverPrivate, serverPublic := testKeys(t, 16)
	quiet := device.NewLogger(device.LogLevelSilent, "")

	server := tuntest.NewChannelTUN()
	serverDev := device.NewDevice(server.TUN(), &bind{
		ctx: context.Background(),
		listenFunc: func(context.Context) (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		},
	}, quiet)
	t.Cleanup(serverDev.Close)
	if err := serverDev.IpcSet("private_key=" + serverPrivate + "\npublic_key=" + clientPublic + "\nallowed_ip=10.0.0.2/32\n"); err != nil {
		t.Fatal(err)
	}
	if err := serverDev.Up(); err != nil {
		t.Fatal(err)
	}

	tunnel := &testTunnel{
		path:   newTestPath(t, serverDev.Bind().(*bind).LocalAddr().(*net.UDPAddr).Port),
		client: tuntest.NewChannelTUN(),
		server: server,
	}
	tunnel.bind = &bind{
		ctx:           context.Background(),
		Wnoise:        "random",
		WnoisecountTo: 1, WnoisecountFrom: 1,
	}
	tunnel.bind.listenFunc = func(context.Context) (net.PacketConn, error) {
		return newRotator(limit, func() (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		}, func() {
			var key device.NoisePublicKey
			if key.FromHex(serverPublic) != nil {
				return
			}
			if peer := tunnel.dev.LookupPeer(key); peer != nil {
				peer.ExpireCurrentKeypairs()
				peer.SendHandshakeInitiation(false)
			}
		})
	}
	tunnel.dev = device.NewDevice(tunnel.client.TUN(), tunnel.bind, quiet)
	t.Cleanup(tunnel.dev.Close)
	if err := tunnel.dev.IpcSet("private_key=" + clientPrivate + "\npublic_key=" + serverPublic + "\nallowed_ip=0.0.0.0/0\nendpoint=" + tunnel.path.front.LocalAddr().String() + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := tunnel.dev.Up(); err != nil {
		t.Fatal(err)
	}
	return tunnel
}

// roundTrip sends a packet there and one back, and again if one does not arrive.
func (tunnel *testTunnel) roundTrip(t *testing.T, limit time.Duration) time.Duration {
	t.Helper()
	client, server := netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.1")
	started := time.Now()
	for time.Since(started) < limit {
		tunnel.client.Outbound <- tuntest.Ping(server, client)
		select {
		case <-tunnel.server.Inbound:
		case <-time.After(200 * time.Millisecond):
			continue
		}
		tunnel.server.Outbound <- tuntest.Ping(client, server)
		select {
		case <-tunnel.client.Inbound:
			return time.Since(started)
		case <-time.After(200 * time.Millisecond):
		}
	}
	t.Fatal("nothing came through in ", limit)
	return 0
}

func TestRotationPorts(t *testing.T) {
	const limit = 9
	tunnel := newTestTunnel(t, limit)
	for range 100 {
		tunnel.roundTrip(t, 3*time.Second)
		time.Sleep(10 * time.Millisecond) // the limit is not kept if it is reached too soon
	}

	p := tunnel.path
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.order) < 100/limit {
		t.Error("ports: ", len(p.order))
	}
	for i, key := range p.order {
		sent := p.sent[key]
		if len(sent) > limit+3 {
			t.Error("packets on one port: ", len(sent))
		}
		if i == len(p.order)-1 {
			break // may be at its start
		}
		if len(sent) < 2 || sent[1] != device.MessageInitiationType {
			t.Errorf("port %d has no handshake after the noise: %v", i, sent)
		}
		for _, b := range sent[min(len(sent), 2):] {
			if b != device.MessageTransportType {
				t.Errorf("port %d has more than one session: %v", i, sent)
			}
		}
	}
}

// Ports that stop working after some packets are left before the limit is reached.
func TestRotationSilentPort(t *testing.T) {
	tunnel := newTestTunnel(t, 1000)
	tunnel.path.mu.Lock()
	tunnel.path.toServer = func(sent int, _ []byte) bool { return sent <= 8 }
	tunnel.path.mu.Unlock()
	for range 12 {
		tunnel.roundTrip(t, 4*time.Second)
	}
}

// A lost response must not cost the five seconds the device itself waits.
func TestRotationLostResponse(t *testing.T) {
	tunnel := newTestTunnel(t, 5)
	responses := 0
	tunnel.path.mu.Lock()
	tunnel.path.toClient = func(p []byte) bool {
		if p[0] != device.MessageResponseType {
			return true
		}
		responses++
		return responses%3 != 0
	}
	tunnel.path.mu.Unlock()
	for range 60 {
		if took := tunnel.roundTrip(t, 4*time.Second); took > 3*time.Second {
			t.Error("took ", took)
		}
		time.Sleep(10 * time.Millisecond)
	}
	tunnel.path.mu.Lock()
	defer tunnel.path.mu.Unlock()
	if responses < 6 {
		t.Error("responses: ", responses)
	}
}

// The response to a handshake can come in on the port before it. The session is good all
// the same, and its packets go out on the port of the handshake.
func TestRotationResponseOnOldPort(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	server.SetDeadline(time.Now().Add(10 * time.Second))
	r, err := newRotator(9, func() (net.PacketConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	message := func(size int, kind byte, index uint32) []byte {
		p := make([]byte, size)
		p[0] = kind
		binary.LittleEndian.PutUint32(p[4:], index)
		return p
	}
	// what the server gets, and from where
	send := func(p []byte) net.Addr {
		t.Helper()
		if _, err := r.WriteTo(p, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 200)
		n, from, err := server.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n != len(p) || buf[0] != p[0] {
			t.Fatal("the server got another packet")
		}
		return from
	}
	respond := func(to net.Addr, session, handshake uint32) {
		t.Helper()
		p := message(device.MessageResponseSize, device.MessageResponseType, session)
		binary.LittleEndian.PutUint32(p[8:], handshake)
		if _, err := server.WriteTo(p, to); err != nil {
			t.Fatal(err)
		}
		if _, _, err := r.ReadFrom(make([]byte, 200)); err != nil {
			t.Fatal(err)
		}
	}

	first := send(message(device.MessageInitiationSize, device.MessageInitiationType, 1))
	respond(first, 101, 1)
	if from := send(message(64, device.MessageTransportType, 101)); from.String() != first.String() {
		t.Error("data of the first session from ", from, ", not ", first)
	}
	second := send(message(device.MessageInitiationSize, device.MessageInitiationType, 2))
	if second.String() == first.String() {
		t.Fatal("the same port")
	}
	respond(first, 102, 2)
	if from := send(message(64, device.MessageTransportType, 102)); from.String() != second.String() {
		t.Error("data of the second session from ", from, ", not ", second)
	}
	if from := send(message(64, device.MessageTransportType, 101)); from.String() != first.String() {
		t.Error("late data of the first session from ", from, ", not ", first)
	}
}

// Without any response the tries come to an end, and closing leaves nothing behind.
func TestRotationNoResponse(t *testing.T) {
	var mu sync.Mutex
	opened, rekeyed := 0, 0
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	var r net.PacketConn
	initiation := func(index uint32) {
		p := make([]byte, device.MessageInitiationSize)
		p[0] = device.MessageInitiationType
		binary.LittleEndian.PutUint32(p[4:], index)
		if _, err := r.WriteTo(p, server.LocalAddr()); err != nil {
			t.Error(err)
		}
	}
	r, err = newRotator(9, func() (net.PacketConn, error) {
		mu.Lock()
		opened++
		mu.Unlock()
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}, func() {
		mu.Lock()
		rekeyed++
		index := uint32(rekeyed)
		mu.Unlock()
		initiation(index)
	})
	if err != nil {
		t.Fatal(err)
	}
	rot := r.(*rotator)
	rot.rtt = time.Millisecond
	handshakes := func(want int) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if rekeyed != want || opened != want+1 {
			t.Error("handshakes: ", rekeyed, ", ports: ", opened, ", expected ", want)
		}
	}
	initiation(100)
	time.Sleep(rotationMinWait * 4) // tries after one and three times that
	handshakes(2)

	rot.mu.Lock()
	rot.tries = rotationTries
	index := rot.index
	rot.mu.Unlock()
	rot.checkResponse(index)
	time.Sleep(rotationMinGap * 2)
	handshakes(2)

	// data of a session without a port goes nowhere
	stale := make([]byte, 64)
	stale[0] = device.MessageTransportType
	if n, err := r.WriteTo(stale, server.LocalAddr()); n != len(stale) || err != nil {
		t.Error(n, err)
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
	if err := r.Close(); err != nil {
		t.Error(err)
	}
	if _, _, err := r.ReadFrom(stale); err != net.ErrClosed {
		t.Error("read after close: ", err)
	}
	if len(rot.ports) != 0 {
		t.Error("ports left")
	}
}

var _ conn.Bind = (*bind)(nil)
