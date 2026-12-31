package masque

import (
	gonet "net"
	"testing"

	"github.com/GFW-knocker/Xray-core/common/net"
)

type packetFrom struct {
	net.PacketConn
	from *gonet.UDPAddr
}

func (c packetFrom) ReadFrom(b []byte) (int, net.Addr, error) { return copy(b, "x"), c.from, nil }

// Replies from the target carry the address that the target was given as, others the
// one they come from.
func TestUDPReplySource(t *testing.T) {
	target := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 1), Port: 53}
	other := &gonet.UDPAddr{IP: gonet.IPv4(192, 0, 2, 2), Port: 54}
	domain := net.DomainAddress("example.com")
	for _, c := range []struct {
		from     *gonet.UDPAddr
		dialAddr net.Address
		want     net.Destination
	}{
		{target, domain, net.UDPDestination(domain, 53)},
		{target, net.IPAddress(target.IP), net.UDPDestination(net.IPAddress(target.IP), 53)},
		{target, nil, net.UDPDestination(net.IPAddress(target.IP), 53)},
		{other, domain, net.UDPDestination(net.IPAddress(other.IP), 54)},
	} {
		conn := &udpConn{PacketConn: packetFrom{from: c.from}, dest: target, dialAddr: c.dialAddr}
		mb, err := conn.ReadMultiBuffer()
		if err != nil {
			t.Fatal(err)
		}
		if got := *mb[0].UDP; got != c.want {
			t.Errorf("from %v with %v: %v, want %v", c.from, c.dialAddr, got, c.want)
		}
	}
}
