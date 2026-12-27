package internet

import (
	"context"
	"fmt"
	gonet "net"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// Methods of TcpReset.
const (
	ResetTTL = "ttl"
	ResetSeq = "seq"
)

const (
	resetTimeout = 9 * time.Second
	// attempts that run at the same time for one connection
	resetAttempts = 4
	resetStagger  = 4 * time.Millisecond
	// connections that are made at the same time to one server
	resetDials = 2
	// rounds that fail before the next lower TTL is tried, and how many are tried
	resetPatience = 2
	resetLower    = 2
)

// resetServer is what the connections to one server share.
type resetServer struct {
	dials chan struct{}

	access sync.Mutex
	fails  int // rounds in a row
	lower  int // than the TTL to begin with
}

var (
	resetAccess  sync.Mutex
	resetServers = map[string]*resetServer{}
)

func resetServerFor(key string) *resetServer {
	resetAccess.Lock()
	defer resetAccess.Unlock()
	s := resetServers[key]
	if s == nil {
		if len(resetServers) > 1000 {
			clear(resetServers)
		}
		s = &resetServer{dials: make(chan struct{}, resetDials)}
		resetServers[key] = s
	}
	return s
}

// done takes the result of a round that used lower.
func (s *resetServer) done(ok bool, lower int) {
	s.access.Lock()
	defer s.access.Unlock()
	if ok {
		s.fails = 0
		return
	}
	if lower != s.lower {
		return
	}
	if s.fails++; s.fails >= resetPatience {
		s.fails = 0
		s.lower = (s.lower + 1) % (resetLower + 1)
	}
}

func (s *resetServer) current() int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.lower
}

// resetRoute is where the connections to a server leave from.
type resetRoute struct {
	local  net.IP
	device string
	remote *net.TCPAddr
}

// dialTCPReset connects to dest by sockopt's "tcpReset".
func dialTCPReset(ctx context.Context, src net.Address, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	if err := resetSupported(); err != nil {
		return nil, errors.New("tcpReset: not supported on this system").Base(err)
	}
	ctx, cancel := context.WithTimeout(ctx, resetTimeout)
	defer cancel()
	remote, err := resolveReset(ctx, dest)
	if err != nil {
		return nil, err
	}
	route := &resetRoute{remote: remote}
	if src != nil && src != net.AnyIP && src.Family().IsIPv4() {
		route.local = src.IP()
	}
	if err := route.find(sockopt); err != nil {
		return nil, errors.New("tcpReset: no route to ", remote).Base(err)
	}

	reset := sockopt.TcpReset
	auto := reset.Method == ResetTTL && reset.Ttl == 0
	var hops *Hops
	ttl := int(reset.Ttl)
	if auto {
		hops = HopsTo(route.local, remote, sockopt)
		distance, err := hops.Get(ctx)
		if err != nil {
			return nil, errors.New("tcpReset: ", remote).Base(err)
		}
		ttl = distance - 1
	}

	server := resetServerFor(fmt.Sprint(route.local, " ", remote, " ", reset.Method, " ", reset.Ttl))
	select {
	case server.dials <- struct{}{}:
		defer func() { <-server.dials }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	start := time.Now()
	for round := 1; ; round++ {
		lower := 0
		if auto {
			lower = server.current()
		}
		conn, err := route.race(ctx, max(ttl-lower, 1), sockopt)
		if ctx.Err() == nil || err == nil {
			server.done(err == nil, lower)
		}
		if err == nil {
			errors.LogInfo(ctx, "tcpReset: connected to ", remote, " in ", time.Since(start).Round(time.Millisecond), ", round ", round)
			return conn, nil
		}
		errors.LogDebugInner(ctx, err, "tcpReset: round ", round, " to ", remote, " failed")
		if ctx.Err() != nil || errors.Cause(err) == errResetSystem {
			if auto {
				hops.Renew()
			}
			return nil, errors.New("tcpReset: can't connect to ", remote).Base(err)
		}
	}
}

// errResetSystem is for what another round doesn't change.
var errResetSystem = errors.New("the system refuses it")

func resolveReset(ctx context.Context, dest net.Destination) (*net.TCPAddr, error) {
	var ip net.IP
	if dest.Address.Family().IsDomain() {
		ips, err := gonet.DefaultResolver.LookupIP(ctx, "ip4", dest.Address.Domain())
		if err != nil {
			return nil, err
		}
		ip = ips[0]
	} else {
		ip = dest.Address.IP()
	}
	if ip = ip.To4(); ip == nil {
		return nil, errors.New("tcpReset: only for IPv4, not ", dest)
	}
	return &net.TCPAddr{IP: ip, Port: int(dest.Port)}, nil
}

// race returns the first of several attempts that succeeds.
func (r *resetRoute) race(ctx context.Context, ttl int, sockopt *SocketConfig) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, resetAttempts)
	for i := range resetAttempts {
		go func() {
			conn, err := r.attempt(ctx, i, ttl, sockopt)
			results <- result{conn, err}
		}()
	}
	var failed error
	for i := range resetAttempts {
		got := <-results
		if got.err != nil {
			errors.LogDebugInner(ctx, got.err, "tcpReset: attempt with ", ttl)
			if failed == nil || errors.Cause(got.err) == errResetSystem {
				failed = got.err
			}
			continue
		}
		cancel()
		go func() {
			for range resetAttempts - 1 - i {
				if late := <-results; late.conn != nil {
					late.conn.Close()
				}
			}
		}()
		return got.conn, nil
	}
	cancel()
	return nil, failed
}
