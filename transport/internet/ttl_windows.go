package internet

import "golang.org/x/sys/windows"

// TTLOption returns the socket option for the TTL, or the hop limit.
func TTLOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	return windows.IPPROTO_IP, windows.IP_TTL
}

// SetTTL sets the TTL of what the socket fd sends.
func SetTTL(fd uintptr, ipv6 bool, ttl int) error {
	level, option := TTLOption(ipv6)
	return windows.SetsockoptInt(windows.Handle(fd), level, option, ttl)
}
