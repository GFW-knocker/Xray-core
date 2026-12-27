package internet

import "golang.org/x/sys/unix"

// TTLOption returns the socket option for the TTL, or the hop limit.
func TTLOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

// SetTTL sets the TTL of what the socket fd sends.
func SetTTL(fd uintptr, ipv6 bool, ttl int) error {
	level, option := TTLOption(ipv6)
	return unix.SetsockoptInt(int(fd), level, option, ttl)
}
