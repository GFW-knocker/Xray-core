package internet

import (
	"context"
	gonet "net"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// Methods of TcpReset.
const (
	ResetTTL = "ttl"
	ResetSeq = "seq"
)

const resetTimeout = 9 * time.Second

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

	conn, err := route.connect(ctx, ttl, auto, sockopt)
	if err != nil {
		if auto {
			hops.Renew()
		}
		return nil, errors.New("tcpReset: can't connect to ", remote).Base(err)
	}
	return conn, nil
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
