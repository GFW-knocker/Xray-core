package masque

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"io"
	stdnet "net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	"github.com/GFW-knocker/Xray-core/common/buf"
	xnet "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// echoDispatcher sends back what comes in the connections of the tunnels.
type echoDispatcher struct{ inbounds chan *session.Inbound }

func (d *echoDispatcher) Dispatch(context.Context, xnet.Destination) (*buf.Link, error) {
	return nil, io.ErrClosedPipe
}

func (d *echoDispatcher) DispatchLink(ctx context.Context, _ xnet.Destination, link *buf.Link) error {
	select {
	case d.inbounds <- session.InboundFromContext(ctx):
	default:
	}
	return buf.Copy(link.Reader, link.Writer)
}

func freePort(t *testing.T) xnet.Port {
	t.Helper()
	for range 20 {
		listener, err := stdnet.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := listener.Addr().(*stdnet.TCPAddr).Port
		packets, err := stdnet.ListenPacket("udp", listener.Addr().String())
		listener.Close()
		if err == nil {
			packets.Close()
			return xnet.Port(port)
		}
	}
	t.Fatal("no port is free")
	return 0
}

func userFor(t *testing.T, email string, key *ecdsa.PrivateKey) *protocol.User {
	t.Helper()
	public, err := MarshalPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return &protocol.User{Email: email, Account: serial.ToTypedMessage(&Account{PublicKey: public})}
}

func startServer(t *testing.T, users ...*protocol.User) (*Server, *echoDispatcher, string) {
	t.Helper()
	key := testKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	policies, err := policy.New(context.Background(), &policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	dispatcher := &echoDispatcher{inbounds: make(chan *session.Inbound, 16)}
	s := &Server{
		ctx: ctx,
		conf: &ServerConfig{
			PrivateKey: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
			Address:    []string{"172.16.0.2/32", "fd00::2/64"},
			Users:      users,
			H3:         true,
			H2:         true,
		},
		policyManager:  policies,
		dispatcher:     dispatcher,
		tag:            "in",
		source:         xnet.TCPDestination(xnet.LocalHostIP, freePort(t)),
		streamSettings: &internet.MemoryStreamConfig{},
	}
	if err := s.init(); err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		cancel()
	})
	pin := PublicKeySHA256(s.certificate.Leaf)
	return s, dispatcher, hex.EncodeToString(pin[:])
}

func clientOf(s *Server, pin string, key *ecdsa.PrivateKey, transport Config_Transport) *Handler {
	network := xnet.Network_UDP
	if transport == Config_H2 {
		network = xnet.Network_TCP
	}
	return &Handler{
		conf: &Config{
			Transport:                 transport,
			Authority:                 DefaultAuthority,
			Path:                      DefaultPath,
			ConnectProtocol:           DefaultConnectProtocol,
			PinnedPeerPublicKeySha256: []string{pin},
		},
		streamSettings: &internet.MemoryStreamConfig{},
		endpoint:       xnet.Destination{Address: s.source.Address, Port: s.source.Port, Network: network},
		privateKey:     key,
		mtu:            DefaultMTU,
	}
}

func forBothCarriers(t *testing.T, test func(*testing.T, Config_Transport)) {
	t.Run("h3", func(t *testing.T) { test(t, Config_H3) })
	t.Run("h2", func(t *testing.T) { test(t, Config_H2) })
}

func TestServerCarriesWhatOurClientSends(t *testing.T) {
	forBothCarriers(t, func(t *testing.T, transport Config_Transport) {
		key := testKey(t)
		s, dispatcher, pin := startServer(t, userFor(t, "a@example.com", key))
		client := clientOf(s, pin, key, transport)
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		tunnel, err := client.session(ctx)
		if err != nil {
			t.Fatal(err)
		}

		for _, target := range []string{"192.0.2.7:80", "[2001:db8::7]:80"} {
			conn, err := tunnel.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(target))
			if err != nil {
				t.Fatal(target, err)
			}
			conn.SetDeadline(time.Now().Add(15 * time.Second))
			sent := bytes.Repeat([]byte("0123456789abcdef"), 40000)
			go conn.Write(sent)
			got := make([]byte, len(sent))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatal(target, err)
			}
			if !bytes.Equal(got, sent) {
				t.Fatal(target, ": the data came back changed")
			}
			conn.Close()
		}

		inbound := <-dispatcher.inbounds
		if inbound.User.Email != "a@example.com" || inbound.Name != "masque" || inbound.Tag != "in" {
			t.Error("the connection is not known as that of the client: ", inbound)
		}
		if !inbound.Source.Address.IP().IsLoopback() {
			t.Error("the source is ", inbound.Source, ", want where the client really is")
		}

		conn, err := tunnel.tnet.DialUDPAddrPort(netip.AddrPort{}, netip.MustParseAddrPort("192.0.2.7:53"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		// The last one is as large as a packet of the tunnel can be.
		for _, size := range []int{1, 500, DefaultMTU - 28} {
			sent := bytes.Repeat([]byte{7}, size)
			if transport == Config_H3 && size > 1200 {
				// The client may not know yet that the path takes it.
				continue
			}
			if _, err := conn.Write(sent); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, 2000)
			n, err := conn.Read(got)
			if err != nil {
				t.Fatal(size, err)
			}
			if !bytes.Equal(got[:n], sent) {
				t.Fatal("a packet of ", size, " bytes came back changed")
			}
		}
	})
}

func TestServerRefusesAKeyItDoesNotKnow(t *testing.T) {
	forBothCarriers(t, func(t *testing.T, transport Config_Transport) {
		s, _, pin := startServer(t, userFor(t, "a@example.com", testKey(t)))
		client := clientOf(s, pin, testKey(t), transport)
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := client.session(ctx); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatal("got ", err, ", want 403")
		}
	})
}

func TestServerUsersComeAndGo(t *testing.T) {
	forBothCarriers(t, func(t *testing.T, transport Config_Transport) {
		s, _, pin := startServer(t)
		key := testKey(t)
		client := clientOf(s, pin, key, transport)
		defer client.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		user, err := userFor(t, "B@example.com", key).ToMemoryUser()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AddUser(ctx, user); err != nil {
			t.Fatal(err)
		}
		if err := s.AddUser(ctx, user); err == nil {
			t.Error("the same user was added twice")
		}
		if s.GetUser(ctx, "b@example.com") != user || s.GetUsersCount(ctx) != 1 || len(s.GetUsers(ctx)) != 1 {
			t.Error("the user is not listed")
		}
		tunnel, err := client.session(ctx)
		if err != nil {
			t.Fatal(err)
		}

		if err := s.RemoveUser(ctx, "b@example.com"); err != nil {
			t.Fatal(err)
		}
		select {
		case <-tunnel.ctx.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the tunnel outlives the user")
		}
		if _, err := client.session(ctx); err == nil {
			t.Error("a removed user got in")
		}
		if err := s.RemoveUser(ctx, "b@example.com"); err == nil {
			t.Error("a user was removed twice")
		}
	})
}

// A client that vanishes takes nothing down with it.
func TestServerSurvivesClientsThatVanish(t *testing.T) {
	forBothCarriers(t, func(t *testing.T, transport Config_Transport) {
		key := testKey(t)
		s, _, pin := startServer(t, userFor(t, "a@example.com", key))
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for range 10 {
			client := clientOf(s, pin, key, transport)
			tunnel, err := client.session(ctx)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := tunnel.tnet.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort("192.0.2.7:80"))
			if err != nil {
				t.Fatal(err)
			}
			go conn.Write(make([]byte, 1<<20))
			time.Sleep(20 * time.Millisecond)
			client.Close()
		}
	})
}

func TestServerSettingsAreChecked(t *testing.T) {
	for name, change := range map[string]func(*Server){
		"privateKey": func(s *Server) { s.conf.PrivateKey = "" },
		"network":    func(s *Server) { s.streamSettings.ProtocolName = "websocket" },
		"security":   func(s *Server) { s.streamSettings.SecurityType = "reality" },
		"address":    func(s *Server) { s.conf.Address = []string{"10.0.0.1/8", "10.0.0.2"} },
	} {
		s := &Server{ctx: context.Background(), conf: &ServerConfig{}, streamSettings: &internet.MemoryStreamConfig{}}
		der, _ := x509.MarshalPKCS8PrivateKey(testKey(t))
		s.conf.PrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		change(s)
		if err := s.init(); err == nil || !strings.Contains(err.Error(), name) {
			t.Error(name, ": got ", err)
		}
	}
}

func TestAddressAssignIsWhatTheClientReads(t *testing.T) {
	prefixes, err := ParseAssignedAddresses([]string{"10.7.0.2/24", "fd00::2"})
	if err != nil {
		t.Fatal(err)
	}
	kind, value, err := newCapsuleReader(bytes.NewReader(appendAddressAssign(nil, prefixes))).next()
	if err != nil || kind != capsuleAddressAssign {
		t.Fatal(kind, err)
	}
	assigned, err := parseAddressAssign(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(assigned) != 2 || assigned[0].Prefix.String() != "10.7.0.2/32" || assigned[1].Prefix.String() != "fd00::2/128" {
		t.Fatal(assigned)
	}
}

func TestParsePublicKey(t *testing.T) {
	key := testKey(t)
	certificate, err := SelfSignedCertificate(key)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	text, err := MarshalPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{text, " " + text + "\n", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))} {
		hash, err := ParsePublicKey(form)
		if err != nil {
			t.Fatal(err)
		}
		if hash != PublicKeySHA256(certificate.Leaf) {
			t.Error("not the hash that the client is known by")
		}
	}
	private, _ := x509.MarshalPKCS8PrivateKey(key)
	for _, form := range []string{"", "hello", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))} {
		if _, err := ParsePublicKey(form); err == nil {
			t.Errorf("%q was taken as a public key", form)
		}
	}
}

func TestLimitSegments(t *testing.T) {
	mss := func(size uint16) []byte { return []byte{2, 4, byte(size >> 8), byte(size)} }
	stamps := []byte{1, 1, 8, 10, 1, 2, 3, 4, 5, 6, 7, 8}
	for _, options := range [][]byte{
		append(mss(1240), stamps...),
		append(bytes.Clone(stamps), mss(1240)...),
		append(append([]byte{1}, mss(1240)...), 3, 3, 5),
	} {
		for _, v6 := range []bool{false, true} {
			ip, want := 20, uint16(1192)
			source, dest := make([]byte, 4), []byte{10, 0, 0, 2}
			if v6 {
				ip, want = 40, 1172
				source, dest = make([]byte, 16), bytes.Repeat([]byte{9}, 16)
			}
			packet := make([]byte, ip+20+len(options))
			packet[0], packet[9] = 0x45, 6
			if v6 {
				packet[0], packet[6], packet[9] = 0x60, 6, 0
			}
			tcp := header.TCP(packet[ip:])
			tcp[12], tcp[13] = byte(20+len(options))/4<<4, 0x12
			copy(tcp[20:], options)
			sum := func() uint16 {
				total := uint32(6) + uint32(len(tcp))
				for _, part := range [][]byte{source, dest, tcp} {
					for i := 0; i < len(part); i += 2 {
						total += uint32(binary.BigEndian.Uint16(part[i:]))
					}
				}
				for total > 0xffff {
					total = total&0xffff + total>>16
				}
				return uint16(total)
			}
			binary.BigEndian.PutUint16(tcp[16:], ^sum())
			if sum() != 0xffff {
				t.Fatal("the test is wrong")
			}

			limitSegments(packet, serverSegment)
			if got := header.ParseSynOptions(tcp[20:], true).MSS; got != want {
				t.Errorf("v6 %v, options %x: segments of %d, want %d", v6, options, got, want)
			}
			if sum() != 0xffff {
				t.Errorf("v6 %v, options %x: the checksum is wrong", v6, options)
			}

			before := bytes.Clone(packet)
			limitSegments(packet, 1400)
			tcp[13] = 0x10
			limitSegments(packet, 600)
			before[ip+13] = 0x10
			if !bytes.Equal(before, packet) {
				t.Error("a packet was changed that is small enough or not a SYN")
			}
		}
	}
	// Whatever comes, it does not panic.
	for n := range 60 {
		for _, first := range []byte{0x45, 0x4f, 0x60} {
			packet := bytes.Repeat([]byte{2}, n)
			if n > 9 {
				packet[0], packet[6], packet[9] = first, 6, 6
			}
			limitSegments(packet, 600)
		}
	}
}

func TestQueueDelay(t *testing.T) {
	start := time.Now()
	run := func(delay time.Duration, behind int) (dropped int) {
		var d queueDelay
		for i := range 1000 {
			now := start.Add(time.Duration(i) * time.Millisecond)
			if d.drop(now.Add(-delay), now, behind) {
				dropped++
			}
		}
		return dropped
	}
	if n := run(queueTarget/2, 100); n != 0 {
		t.Error(n, " dropped of a queue that is fast")
	}
	if n := run(queueMost*2, 0); n != 0 {
		t.Error(n, " dropped with nothing behind")
	}
	slow, slower := run(queueTarget*2, 100), run(queueMost*2, 100)
	if slow == 0 || slow > 50 || slower <= slow || slower > 60 {
		t.Error("dropped ", slow, " and ", slower, " of 1000, want a few")
	}
}
