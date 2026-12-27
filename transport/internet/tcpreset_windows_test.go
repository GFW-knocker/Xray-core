package internet

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/net"
)

// testSegment is from 192.0.2.1:5000 to 192.0.2.2:443, or back.
func testSegment(back bool, flags byte, seq, ack uint32) []byte {
	frame := make([]byte, ethernetHeader+ipv4Header+tcpHeader)
	frame[12] = 8
	copy(frame[ethernetHeader:], []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, 128, 6, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2, 5000 >> 8, 5000 & 0xff, 443 >> 8, 443 & 0xff})
	if back {
		copy(frame[ethernetHeader+12:], []byte{192, 0, 2, 2, 192, 0, 2, 1, 443 >> 8, 443 & 0xff, 5000 >> 8, 5000 & 0xff})
	}
	s, ok := parseSegment(frame)
	if !ok {
		panic("not parsed")
	}
	return s.like(0, flags, seq, ack)
}

func TestSegment(t *testing.T) {
	open, ok := parseSegment(testSegment(false, flagSYN, 7, 0))
	if !ok || open.flags != flagSYN || open.seq != 7 {
		t.Fatal(open)
	}
	for _, ttl := range []int{0, 9} {
		b := open.like(ttl, flagACK, 0xfffffff0, 0x01020304)
		s, ok := parseSegment(b)
		if !ok || s.flags != flagACK || s.seq != 0xfffffff0 || s.ack != 0x01020304 {
			t.Error(s)
		}
		if from, to := s.ports(); from != 5000 || to != 443 {
			t.Error(from, to)
		}
		want := byte(ttl)
		if ttl == 0 {
			want = 128
		}
		ip, tcp := b[s.ip:s.tcp], b[s.tcp:]
		if ip[8] != want {
			t.Error("TTL ", ip[8])
		}
		if checksum(sum16(0, ip)) != 0 || checksum(sum16(sum16(6+tcpHeader, ip[12:]), tcp)) != 0 {
			t.Error("wrong checksum")
		}
	}
	for size := range len(open.frame) {
		if _, ok := parseSegment(open.frame[:size]); ok {
			t.Error("took ", size, " bytes")
		}
	}
}

func TestResetCapture(t *testing.T) {
	c := &resetCapture{flows: map[uint16]*resetFlow{}, wake: make(chan struct{})}
	wait := func(ready func(f *resetFlow) bool) (resetFlow, bool) {
		flow, ok, err := c.wait(context.Background(), 5000, 20*time.Millisecond, ready)
		common.Must(err)
		return flow, ok
	}
	answered := func(f *resetFlow) bool { return f.answer.frame != nil }
	c.take(testSegment(true, flagSYN|flagACK, 90, 8), 443)
	c.take(testSegment(false, flagSYN, 7, 0), 443)
	if _, ok := wait(answered); ok {
		t.Error("took what was before")
	}
	go func() {
		c.take(testSegment(false, flagSYN, 7, 0), 443)
		c.take(testSegment(true, flagSYN|flagACK, 90, 8), 443)
	}()
	if flow, ok := wait(answered); !ok || flow.open.seq != 7 || flow.answer.seq != 90 || flow.alive != 0 || flow.closed {
		t.Error(flow, ok)
	}
	c.take(testSegment(true, flagACK, 91, 8), 443)
	c.take(testSegment(true, flagRST, 91, 0), 443)
	if _, ok := wait(func(f *resetFlow) bool { return f.alive == 1 && f.closed }); !ok {
		t.Error("nothing after the answer")
	}
	c.take(testSegment(false, flagSYN, 1000, 0), 443)
	if flow, _ := wait(answered); flow.closed || flow.open.seq != 1000 {
		t.Error("kept the last one on the port")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := c.wait(ctx, 1, time.Second, answered); err == nil {
		t.Error("not canceled")
	}
}

func TestDeviceOf(t *testing.T) {
	if name, err := deviceOf(netip.MustParseAddr("127.0.0.1")); err != nil || name == "" {
		t.Error(name, err)
	}
	if name, err := deviceOf(netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error(name)
	}
	r := &resetRoute{remote: &net.TCPAddr{IP: net.IP{127, 0, 0, 1}, Port: 443}}
	if err := r.find(&SocketConfig{}); err == nil {
		t.Error("took a local server")
	}
}
