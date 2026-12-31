package masque

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	gotls "crypto/tls"
	"io"
	stdlog "log"
	"net/http"
	"net/netip"
	"runtime"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	proxyman "github.com/GFW-knocker/Xray-core/app/proxyman/inbound"
	"github.com/GFW-knocker/Xray-core/app/routing"
	"github.com/GFW-knocker/Xray-core/app/stats"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/log"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/session"
	coreruntime "github.com/GFW-knocker/Xray-core/core/runtime"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/hysteria/congestion"
	"github.com/GFW-knocker/Xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
	xtls "github.com/GFW-knocker/Xray-core/transport/internet/tls"
	"github.com/GFW-knocker/quic-go"
	"github.com/GFW-knocker/quic-go/http3"
	"google.golang.org/protobuf/proto"
)

// DefaultServerAddress is what clients are given when the configuration does not
// say. It has no IPv6 address, as a client that holds one goes to IPv6 addresses,
// and not every server can.
const DefaultServerAddress = "172.16.0.2/32"

const (
	// serverIdleTimeout is when a tunnel is given up that nothing comes from. Our
	// client sends something every ten or fifteen seconds unless told not to.
	serverIdleTimeout = 60 * time.Second
	// serverPacketSize is what QUIC starts with, before it knows how much the path
	// takes. It fits a path of 1280 bytes, which is what a client has that is
	// itself inside of a tunnel.
	serverPacketSize = 1232
	// serverHandshake is how long the TLS handshake over TCP may take, and a
	// request to come after it.
	serverHandshake = 10 * time.Second
)

// Server is the MASQUE inbound: what Handler opens its tunnels to.
//
// Like the WireGuard inbound it listens by itself, for it may need both a UDP and a
// TCP port, and what it hands to the dispatcher are the connections in the tunnels.
type Server struct {
	ctx           context.Context
	conf          *ServerConfig
	policyManager *policy.Instance
	dispatcher    routing.Dispatcher

	tag             string
	source          net.Destination
	sniffingRequest session.SniffingRequest
	streamSettings  *internet.MemoryStreamConfig
	uplinkCounter   stats.Counter
	downlinkCounter stats.Counter

	users *userList
	// assign is the capsule that tells a client its addresses.
	assign      []byte
	mtu         int
	certificate *gotls.Certificate
	// resetKey is the same after a restart, so that clients of the time before it can
	// be told that their connection is gone instead of waiting until it is idle.
	resetKey quic.StatelessResetKey

	mu      sync.Mutex
	started bool
	closers []func()
}

// NewServer creates the inbound.
func NewServer(ctx context.Context, conf *ServerConfig) (*Server, error) {
	parent := proxyman.FromContext(ctx)
	instance := coreruntime.MustFromContext(ctx)

	s := &Server{
		ctx:             ctx,
		conf:            conf,
		policyManager:   instance.Policy,
		dispatcher:      instance.Dispatcher,
		tag:             parent.Tag,
		source:          parent.Source,
		sniffingRequest: parent.SniffingRequest,
		streamSettings:  parent.StreamSettings,
		uplinkCounter:   parent.UplinkCounter,
		downlinkCounter: parent.DownlinkCounter,
	}
	if err := s.init(); err != nil {
		return nil, err
	}
	return s, nil
}

// init settles what the configuration says.
func (s *Server) init() error {
	if name := s.streamSettings.ProtocolName; name != "" && name != "raw" && name != "tcp" {
		return errors.New(`masque: the inbound has a transport of its own, "network" can't be `, name)
	}
	settings := xtls.ConfigFromStreamSettings(s.streamSettings)
	if settings == nil && s.streamSettings.SecurityType != "" {
		return errors.New(`masque: "security" of the inbound can only be "tls" or left out`)
	}
	if _, err := rand.Read(s.resetKey[:]); err != nil {
		return err
	}
	if settings == nil || len(settings.Certificate) == 0 {
		if s.conf.PrivateKey == "" {
			return errors.New(`masque: the inbound needs a "privateKey", or certificates in "tlsSettings"`)
		}
		key, err := ParsePrivateKey(s.conf.PrivateKey)
		if err != nil {
			return errors.New(`masque: invalid "privateKey"`).Base(err)
		}
		certificate, err := SelfSignedCertificate(key)
		if err != nil {
			return err
		}
		s.certificate = &certificate
	}
	if s.conf.PrivateKey != "" {
		s.resetKey = sha256.Sum256([]byte("masque stateless reset\n" + s.conf.PrivateKey))
	}

	addresses := s.conf.Address
	if len(addresses) == 0 {
		addresses = []string{DefaultServerAddress}
	}
	assigned, err := ParseAssignedAddresses(addresses)
	if err != nil {
		return err
	}
	s.assign = appendAddressAssign(nil, assigned)
	if s.mtu = int(s.conf.Mtu); s.mtu == 0 {
		s.mtu = DefaultMTU
	}

	s.users = newUserList(s.ctx)
	for _, u := range s.conf.Users {
		user, err := u.ToMemoryUser()
		if err != nil {
			return errors.New("masque: bad client ", u.Email).Base(err)
		}
		if err := s.users.add(user); err != nil {
			return err
		}
	}
	return nil
}

// ParseAssignedAddresses reads the "address" of the inbound, in CIDR or bare form:
// one for each family at most.
func ParseAssignedAddresses(addresses []string) ([]netip.Prefix, error) {
	var parsed []netip.Prefix
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address)
		if err != nil {
			addr, err := netip.ParseAddr(address)
			if err != nil {
				return nil, errors.New(`masque: "address" entry `, address, " is neither an address nor a prefix")
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		addr := prefix.Addr()
		if addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() || addr.IsLoopback() || addr.IsMulticast() {
			return nil, errors.New(`masque: "address" entry `, address, " is not one that a client can hold")
		}
		for _, other := range parsed {
			if other.Addr().Is4() == addr.Is4() {
				return nil, errors.New(`masque: "address" takes one IPv4 and one IPv6 address at most, every client is given the same`)
			}
		}
		// Only the address itself is the client's, whatever network it was written with.
		parsed = append(parsed, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return parsed, nil
}

// appendAddressAssign is the capsule that parseAddressAssign reads the value of.
func appendAddressAssign(dst []byte, assigned []netip.Prefix) []byte {
	var value []byte
	for _, prefix := range assigned {
		version := byte(6)
		if prefix.Addr().Is4() {
			version = 4
		}
		// The first byte is the request that this answers: none.
		value = append(value, 0, version)
		value = append(value, prefix.Addr().AsSlice()...)
		value = append(value, byte(prefix.Bits()))
	}
	return appendCapsule(dst, capsuleAddressAssign, value)
}

// tlsConfig is the server's side of buildTLSConfig.
func (s *Server) tlsConfig(alpn ...string) *gotls.Config {
	config := new(gotls.Config)
	if settings := xtls.ConfigFromStreamSettings(s.streamSettings); settings != nil {
		config = settings.GetTLSConfig()
	}
	config.NextProtos = alpn
	if s.certificate != nil {
		config.GetCertificate = nil
		config.Certificates = []gotls.Certificate{*s.certificate}
	}
	// Only asked for, and not looked at until there is a request for a tunnel. TLS
	// makes sure that the client holds the key of what it sends.
	config.ClientAuth = gotls.RequestClientCert
	config.VerifyPeerCertificate = nil
	return config
}

// Start implements common.Runnable.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return nil
	}
	if s.source.Address.Family().IsDomain() || s.source.Port == 0 {
		return errors.New("masque: the inbound needs an IP address and a port to listen on")
	}
	s.started = true

	if s.conf.H3 {
		if err := s.listenH3(); err != nil {
			s.close()
			return err
		}
	}
	if s.conf.H2 {
		if err := s.listenH2(); err != nil {
			s.close()
			return err
		}
	}
	return nil
}

// Close implements common.Closable.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.close()
	return nil
}

func (s *Server) close() {
	for _, closer := range s.closers {
		closer()
	}
	s.closers = nil
}

// listenH3 takes tunnels on the UDP port.
func (s *Server) listenH3() error {
	params := s.streamSettings.QuicParams
	if params == nil {
		params = &internet.QuicParams{BbrProfile: string(bbr.ProfileStandard)}
	}
	switch params.Congestion {
	case "", congestion.TypeReno, congestion.TypeBBR, congestion.TypeForceBrutal:
	default:
		return errors.New("masque: unknown congestion control ", params.Congestion)
	}

	pktConn, err := s.streamSettings.FinalMask.ListenUDP(s.ctx, &net.UDPAddr{IP: s.source.Address.IP(), Port: int(s.source.Port)})
	if err != nil {
		return errors.New("masque: failed to listen on UDP ", s.source.NetAddr()).Base(err)
	}
	if s.uplinkCounter != nil || s.downlinkCounter != nil {
		pktConn = &countingPacketConn{PacketConn: pktConn, read: s.uplinkCounter, write: s.downlinkCounter}
	}

	config := &quic.Config{
		// Not optional: the packets are the datagrams.
		EnableDatagrams:                true,
		InitialPacketSize:              serverPacketSize,
		InitialStreamReceiveWindow:     params.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         params.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: params.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     params.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(params.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(params.KeepAlivePeriod) * time.Second,
		MaxIncomingStreams:             params.MaxIncomingStreams,
		DisablePathMTUDiscovery:        params.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
	}
	if config.MaxIdleTimeout == 0 {
		config.MaxIdleTimeout = serverIdleTimeout
	}

	transport := &quic.Transport{Conn: pktConn, DisableGSO: params.DisableGSO}
	if !params.DisableStatelessReset {
		transport.StatelessResetKey = &s.resetKey
	}
	listener, err := transport.Listen(s.tlsConfig("h3"), config)
	if err != nil {
		// The socket first, see h3Tunnel.Close.
		pktConn.Close()
		transport.Close()
		return errors.New("masque: failed to listen for QUIC on ", s.source.NetAddr()).Base(err)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	s.closers = append(s.closers, func() {
		cancel()
		listener.Close()
		transport.Close()
		pktConn.Close()
	})

	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				if ctx.Err() == nil {
					errors.LogErrorInner(s.ctx, err, "masque: no more QUIC connections are taken")
				}
				return
			}
			congestion.UseNamed(conn, params.Congestion, congestion.TypeBBR, params.BbrProfile,
				params.BrutalUp, 0, params.BrutalDisableLossCompensation)
			go s.serveH3(ctx, conn)
		}
	}()
	errors.LogInfo(s.ctx, "masque: listening for HTTP/3 on UDP ", s.source.NetAddr())
	return nil
}

// serveH3 answers the requests of one QUIC connection until it ends.
func (s *Server) serveH3(ctx context.Context, conn *quic.Conn) {
	stop := context.AfterFunc(ctx, func() { conn.CloseWithError(0, "") })
	defer stop()

	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// An extended CONNECT has the name of the protocol in place of the version.
			token := r.Proto
			if token == "HTTP/3.0" {
				token = ""
			}
			certificates := conn.ConnectionState().TLS.PeerCertificates
			user := s.authorize(w, r, token, &gotls.ConnectionState{PeerCertificates: certificates})
			if user == nil {
				return
			}
			s.serveH3Tunnel(w, r, conn, user)
		}),
	}
	err := server.ServeQUICConn(conn)
	conn.CloseWithError(0, "")
	errors.LogDebugInner(s.ctx, err, "masque: the connection of ", conn.RemoteAddr(), " ended")
}

// listenH2 takes tunnels on the TCP port.
func (s *Server) listenH2() error {
	mask := s.streamSettings.FinalMask
	mask.SocketSettings = withShortBuffer(mask.SocketSettings)
	listener, err := mask.ListenTCP(s.ctx, &net.TCPAddr{IP: s.source.Address.IP(), Port: int(s.source.Port)})
	if err != nil {
		return errors.New("masque: failed to listen on TCP ", s.source.NetAddr()).Base(err)
	}
	if s.uplinkCounter != nil || s.downlinkCounter != nil {
		listener = &countingListener{Listener: listener, read: s.uplinkCounter, write: s.downlinkCounter}
	}

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	server := &http.Server{
		Protocols:         protocols,
		ReadHeaderTimeout: serverHandshake,
		IdleTimeout:       serverIdleTimeout,
		// What anyone can cause by connecting is not worth a line each.
		ErrorLog: stdlog.New(io.Discard, "", 0),
		HTTP2: &http.HTTP2Config{
			// A tunnel is one stream, and what it carries has windows of its own.
			MaxReceiveBufferPerStream:     6 << 20,
			MaxReceiveBufferPerConnection: 6 << 20,
			// The client asks more often than that, so this is only for one that is gone.
			SendPingTimeout: serverIdleTimeout / 2,
			PingTimeout:     serverIdleTimeout / 2,
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := ""
			if r.ProtoMajor == 2 {
				token = r.Header.Get(connectProtocolHeader)
			}
			if user := s.authorize(w, r, token, r.TLS); user != nil {
				s.serveH2Tunnel(w, r, user)
			}
		}),
	}
	s.closers = append(s.closers, func() { server.Close() })

	secured := gotls.NewListener(listener, s.tlsConfig("h2", "http/1.1"))
	go func() {
		if err := server.Serve(secured); err != nil && err != http.ErrServerClosed {
			errors.LogErrorInner(s.ctx, err, "masque: no more TCP connections are taken")
		}
	}()
	errors.LogInfo(s.ctx, "masque: listening for HTTP/2 on TCP ", s.source.NetAddr())
	return nil
}

// withShortBuffer adds to the socket options that the system takes no more than it can
// send soon. What waits there is out of reach for queueDelay.
func withShortBuffer(settings *internet.SocketConfig) *internet.SocketConfig {
	if settings == nil {
		settings = new(internet.SocketConfig)
	} else {
		settings = proto.Clone(settings).(*internet.SocketConfig)
	}
	// TCP_NOTSENT_LOWAT, before the ones of the user so that theirs win.
	settings.CustomSockopt = append([]*internet.CustomSockopt{{
		System: "linux", Network: "tcp", Level: "6", Opt: "25", Value: "65536", Type: "int",
	}}, settings.CustomSockopt...)
	return settings
}

// authorize returns the client that a request for a tunnel is from. Any other
// request it answers itself, and returns nil.
//
// Authority, path and the name of the protocol are not compared with anything: they
// are for the client to choose, and the key is what decides.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, token string, state *gotls.ConnectionState) *protocol.MemoryUser {
	if r.Method != http.MethodConnect || token == "" {
		http.NotFound(w, r)
		return nil
	}
	if state != nil && len(state.PeerCertificates) > 0 {
		if user := s.users.get(PublicKeySHA256(state.PeerCertificates[0])); user != nil {
			return user
		}
	}
	// Not 400: that tells the client to try once more.
	w.WriteHeader(http.StatusForbidden)
	log.Record(&log.AccessMessage{
		From:   r.RemoteAddr,
		To:     "",
		Status: log.AccessRejected,
		Reason: errors.New("masque: the key of the client is not known"),
	})
	return nil
}

// countingListener counts what its connections carry.
type countingListener struct {
	net.Listener
	read  stats.Counter
	write stats.Counter
}

func (l *countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &stat.CounterConnection{Connection: conn, ReadCounter: l.read, WriteCounter: l.write}, nil
}

// AddUser implements proxy.UserManager.
func (s *Server) AddUser(_ context.Context, user *protocol.MemoryUser) error {
	return s.users.add(user)
}

// RemoveUser implements proxy.UserManager. It also ends the tunnels of the user.
func (s *Server) RemoveUser(_ context.Context, email string) error {
	return s.users.remove(email)
}

// GetUser implements proxy.UserManager.
func (s *Server) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	return s.users.getByEmail(email)
}

// GetUsers implements proxy.UserManager.
func (s *Server) GetUsers(context.Context) []*protocol.MemoryUser {
	return s.users.all()
}

// GetUsersCount implements proxy.UserManager.
func (s *Server) GetUsersCount(context.Context) int64 {
	return s.users.count()
}

// Network implements proxy.Inbound: nothing listens on behalf of this one.
func (*Server) Network() []net.Network {
	return []net.Network{}
}

// Process implements proxy.Inbound, and is never called.
func (*Server) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}
