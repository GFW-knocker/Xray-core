package internet

import (
	"context"
	"slices"
	"sync"
	"syscall"

	"github.com/GFW-knocker/Xray-core/app/dns/types"
	"github.com/GFW-knocker/Xray-core/app/outbound"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// GFW-knocker: which DNS client and outbounds DialSystem and LookupForIP use.
//
// Upstream keeps those of the instance created last in two globals, and since
// #7582 a closed instance's outbounds refuse to work. MahsaNG measures delays
// with a second instance in the process that runs the VPN, so every measurement
// left the VPN's dialerProxy and domainStrategy pointing at a closed instance.

// ServicesFromContext returns the DNS client and the outbounds of the instance
// that ctx belongs to, or nils. Package core/runtime sets it.
var ServicesFromContext func(ctx context.Context) (dns.Client, outbound.Manager)

type services struct {
	dns      dns.Client
	outbound outbound.Manager
}

// liveServices has the open instances, the newest last. Dials that carry no
// instance in their context, such as ECH lookups, use the newest one.
var (
	liveServices       []services
	liveServicesAccess sync.RWMutex
)

// InitSystemDialer adds an instance's DNS client and outbounds.
func InitSystemDialer(dc dns.Client, om outbound.Manager) {
	liveServicesAccess.Lock()
	defer liveServicesAccess.Unlock()
	liveServices = append(liveServices, services{dc, om})
}

// ReleaseSystemDialer removes what InitSystemDialer added for om.
func ReleaseSystemDialer(om outbound.Manager) {
	liveServicesAccess.Lock()
	defer liveServicesAccess.Unlock()
	liveServices = slices.DeleteFunc(liveServices, func(s services) bool { return s.outbound == om })
}

func systemServices(ctx context.Context) (dns.Client, outbound.Manager) {
	if ServicesFromContext != nil {
		if dc, om := ServicesFromContext(ctx); om != nil {
			return dc, om
		}
	}
	liveServicesAccess.RLock()
	defer liveServicesAccess.RUnlock()
	if len(liveServices) == 0 {
		return nil, nil
	}
	newest := liveServices[len(liveServices)-1]
	return newest.dns, newest.outbound
}

// DialTCPControlled opens a TCP connection to the address remote with sockopt and
// the registered controllers, like a direct DialSystem, and calls control on the
// socket after them. src may be nil.
func DialTCPControlled(ctx context.Context, src net.IP, remote string, sockopt *SocketConfig, control func(fd uintptr) error) (net.Conn, error) {
	dialer := &net.Dialer{KeepAlive: -1}
	if src != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: src}
	}
	dialer.Control = func(network, address string, c syscall.RawConn) error {
		for _, ctl := range Controllers {
			if err := ctl(network, address, c); err != nil {
				return err
			}
		}
		var err error
		cerr := c.Control(func(fd uintptr) {
			if sockopt != nil {
				if err = applyOutboundSocketOptions(network, address, fd, sockopt); err != nil {
					return
				}
			}
			err = control(fd)
		})
		if cerr != nil {
			return cerr
		}
		return err
	}
	return dialer.DialContext(ctx, "tcp", remote)
}
