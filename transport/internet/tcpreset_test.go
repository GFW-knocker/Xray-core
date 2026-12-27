package internet

import (
	"context"
	"strings"
	"testing"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
)

func resetSockopt(strict bool) *SocketConfig {
	return &SocketConfig{TcpReset: &TcpReset{Method: ResetTTL, Strict: strict, KeepAlive: 5}}
}

// TestTCPResetFallback connects to where it can't work on any system.
func TestTCPResetFallback(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	common.Must(err)
	defer listener.Close()
	dest := net.DestinationFromAddr(listener.Addr())
	conn, err := DialSystem(context.Background(), dest, resetSockopt(false))
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if conn, err := DialSystem(context.Background(), dest, resetSockopt(true)); err == nil {
		conn.Close()
		t.Error("strict, but connected")
	} else if !strings.Contains(err.Error(), "tcpReset") {
		t.Error(err)
	}
}

func TestTCPResetCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if conn, err := DialSystem(ctx, net.TCPDestination(net.ParseAddress("192.0.2.1"), 443), resetSockopt(false)); err == nil {
		conn.Close()
		t.Error("connected")
	}
}

func TestTCPResetOnlyIPv4(t *testing.T) {
	if _, err := resolveReset(context.Background(), net.TCPDestination(net.ParseAddress("2001:db8::1"), 443)); err == nil {
		t.Error("took IPv6")
	}
}

func TestTCPResetLower(t *testing.T) {
	s := resetServerFor("test")
	if s != resetServerFor("test") {
		t.Fatal("not shared")
	}
	fail := func(times, want int) {
		t.Helper()
		for range times {
			s.done(false, s.current())
		}
		if got := s.current(); got != want {
			t.Error("lower by ", got, ", not ", want)
		}
	}
	fail(1, 0)
	s.done(true, 0)
	fail(1, 0)
	fail(1, 1)
	s.done(false, 0) // from before
	fail(1, 1)
	s.done(true, 1)
	fail(2, 2)
	fail(2, 0)
}
