package internet

import (
	"net/netip"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
	"golang.org/x/sys/unix"
)

func TestTCPResetDeviceOf(t *testing.T) {
	if name, err := deviceOf(netip.MustParseAddr("127.0.0.1")); err != nil || name != "lo" {
		t.Error(name, " ", err)
	}
	if name, err := deviceOf(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("found ", name)
	}
}

func TestTCPResetOpen(t *testing.T) {
	r := &resetRoute{local: net.IP{127, 0, 0, 1}, device: "lo", remote: &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 9}}
	p, err := r.open(0)
	common.Must(err)
	defer p.close()
	port := func(fd int) int {
		name, err := unix.Getsockname(fd)
		common.Must(err)
		return name.(*unix.SockaddrInet4).Port
	}
	bound := port(p.conn)
	if bound == 0 || bound != port(p.spare) {
		t.Error("ports ", bound, " and ", port(p.spare))
	}
	// what start does with it
	if n, errno := rawOpen(p.conn, make([]byte, 100), rawAddr([4]byte{127, 0, 0, 1}, 9)); errno != 0 || n != 100 {
		t.Error("sent ", n, " ", errno)
	}
	rawConnect(p.conn, &unix.RawSockaddrInet4{Family: unix.AF_UNSPEC})
	if got := port(p.conn); got != bound {
		t.Error("the port changed from ", bound, " to ", got)
	}
}
