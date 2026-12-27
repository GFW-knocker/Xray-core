package internet

import (
	"context"
	"encoding/binary"
	goerrors "errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/GFW-knocker/Xray-core/common/dice"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"golang.org/x/sys/windows"
)

const (
	// how far below the first TTL to go
	resetLower = 7

	// between the steps of an attempt
	resetGap = 20 * time.Millisecond
	// in case one gets lost
	resetCopies = 2
	// for what the capture has to show
	resetSeen = time.Second
	// for the answer of the server
	resetAlive    = 350 * time.Millisecond
	resetAliveTry = 3

	// how far ahead ResetSeq is
	resetAheadMin = 200
	resetAheadMax = 1000

	// how long a capture stays open without users
	captureIdle = 10 * time.Second
	capturePoll = 100 // ms
	captureSnap = 128
)

// errResetReached is for a server that closed the connection.
var errResetReached = errors.New("the server closed the connection")

func resetReached(ttl int) error {
	if ttl == 0 {
		return errors.New(`not for the method "`, ResetSeq, `"`).Base(errResetReached)
	}
	return errors.New("the TTL ", ttl, " is too high").Base(errResetReached)
}

// The parts of wpcap.dll that are needed.
var (
	pcapCreate, pcapActivate, pcapClose          *windows.Proc
	pcapSnaplen, pcapTimeout, pcapImmediate      *windows.Proc
	pcapDatalink, pcapCompile, pcapSetFilter     *windows.Proc
	pcapFreeCode, pcapNext, pcapSend, pcapGetErr *windows.Proc
)

// resetSupported loads Npcap once.
var resetSupported = sync.OnceValue(func() error {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return err
	}
	// wpcap.dll needs another one from its own directory
	handle, err := windows.LoadLibraryEx(filepath.Join(system, "Npcap", "wpcap.dll"), 0,
		windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return errors.New("it needs Npcap to be installed").Base(err)
	}
	dll := &windows.DLL{Name: "wpcap.dll", Handle: handle}
	for name, proc := range map[string]**windows.Proc{
		"pcap_create":             &pcapCreate,
		"pcap_set_snaplen":        &pcapSnaplen,
		"pcap_set_timeout":        &pcapTimeout,
		"pcap_set_immediate_mode": &pcapImmediate,
		"pcap_activate":           &pcapActivate,
		"pcap_datalink":           &pcapDatalink,
		"pcap_compile":            &pcapCompile,
		"pcap_setfilter":          &pcapSetFilter,
		"pcap_freecode":           &pcapFreeCode,
		"pcap_next_ex":            &pcapNext,
		"pcap_sendpacket":         &pcapSend,
		"pcap_geterr":             &pcapGetErr,
		"pcap_close":              &pcapClose,
	} {
		if *proc, err = dll.FindProc(name); err != nil {
			return errors.New("Npcap is too old").Base(err)
		}
	}
	return nil
})

func pcapInt(proc *windows.Proc, args ...uintptr) int {
	r, _, _ := proc.Call(args...)
	return int(int32(r))
}

// find fills in the local address and the interface.
func (r *resetRoute) find(sockopt *SocketConfig) error {
	if r.local == nil {
		// it sends nothing
		dialer := &net.Dialer{Control: func(network, address string, c syscall.RawConn) error {
			for _, ctl := range Controllers {
				if err := ctl(network, address, c); err != nil {
					return errors.New("failed to apply external controller").Base(err)
				}
			}
			var err error
			if cerr := c.Control(func(fd uintptr) {
				err = applyOutboundSocketOptions(network, address, fd, &SocketConfig{Interface: sockopt.Interface})
			}); cerr != nil {
				return cerr
			}
			return err
		}}
		conn, err := dialer.Dial("udp4", r.remote.String())
		if err != nil {
			return err
		}
		r.local = conn.LocalAddr().(*net.UDPAddr).IP.To4()
		conn.Close()
	}
	if r.local.IsLoopback() || r.local.Equal(r.remote.IP) {
		return errors.New("not for a local server")
	}
	var err error
	r.device, err = deviceOf(netip.AddrFrom4([4]byte(r.local.To4())))
	return err
}

// deviceOf returns what Npcap calls the interface that has the address ip.
func deviceOf(ip netip.Addr) (string, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	var list []byte
	for size := uint32(15000); ; {
		list = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&list[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW || size <= uint32(len(list)) {
			return "", errors.New("can't list the interfaces").Base(err)
		}
	}
	for a := (*windows.IpAdapterAddresses)(unsafe.Pointer(&list[0])); a != nil; a = a.Next {
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if got, ok := netip.AddrFromSlice(u.Address.IP().To4()); ok && got == ip {
				return `\Device\NPF_` + windows.BytePtrToString(a.AdapterName), nil
			}
		}
	}
	return "", errors.New("no interface has the address ", ip)
}

// segment is a captured one, without data.
type segment struct {
	frame    []byte // Ethernet, IPv4 and TCP
	ip, tcp  int    // where they begin
	seq, ack uint32
	flags    byte
}

const (
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10

	ethernetHeader = 14
	ipv4Header     = 20
	tcpHeader      = 20
)

func parseSegment(b []byte) (s segment, ok bool) {
	if len(b) < ethernetHeader+ipv4Header || binary.BigEndian.Uint16(b[12:]) != 0x0800 || b[ethernetHeader]>>4 != 4 {
		return s, false
	}
	s = segment{frame: b, ip: ethernetHeader}
	s.tcp = s.ip + int(b[s.ip]&15)*4
	if b[s.ip+9] != windows.IPPROTO_TCP || len(b) < s.tcp+tcpHeader {
		return s, false
	}
	s.seq = binary.BigEndian.Uint32(b[s.tcp+4:])
	s.ack = binary.BigEndian.Uint32(b[s.tcp+8:])
	s.flags = b[s.tcp+13]
	return s, true
}

func (s *segment) ports() (from, to uint16) {
	return binary.BigEndian.Uint16(s.frame[s.tcp:]), binary.BigEndian.Uint16(s.frame[s.tcp+2:])
}

func sum16(sum uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	return sum
}

func checksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// like returns a segment without options or data that goes the way of s. A ttl of 0 is
// for that of s.
func (s *segment) like(ttl int, flags byte, seq, ack uint32) []byte {
	b := make([]byte, ethernetHeader+ipv4Header+tcpHeader)
	copy(b, s.frame[:ethernetHeader+ipv4Header])
	ip, tcp := b[ethernetHeader:], b[ethernetHeader+ipv4Header:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], ipv4Header+tcpHeader)
	binary.BigEndian.PutUint16(ip[4:], uint16(dice.Roll(1<<16)))
	if ttl != 0 {
		ip[8] = byte(ttl)
	}
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], checksum(sum16(0, ip[:ipv4Header])))
	copy(tcp, s.frame[s.tcp:s.tcp+4])
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = tcpHeader / 4 << 4
	tcp[13] = flags
	if flags&flagRST == 0 {
		binary.BigEndian.PutUint16(tcp[14:], 1024)
	}
	binary.BigEndian.PutUint16(tcp[16:], checksum(sum16(sum16(windows.IPPROTO_TCP+tcpHeader, ip[12:20]), tcp)))
	return b
}

// resetFlow is what a capture shows of one connection.
type resetFlow struct {
	open   segment // the first of this side
	answer segment // the first of the server
	alive  int     // segments of the server without data
	closed bool    // by the server
}

// resetCapture shows how connections to one server open.
type resetCapture struct {
	handle uintptr

	access sync.Mutex
	users  int
	used   time.Time
	flows  map[uint16]*resetFlow // by the local port
	wake   chan struct{}         // closed at each change
	err    error
}

var (
	captureAccess sync.Mutex
	captures      = map[string]*resetCapture{}
)

// capture returns the running capture for the route, or begins one. The user has to
// call release.
func (r *resetRoute) capture() (*resetCapture, error) {
	key := fmt.Sprint(r.device, " ", r.local, " ", r.remote)
	captureAccess.Lock()
	defer captureAccess.Unlock()
	c := captures[key]
	if c == nil {
		handle, err := openCapture(r.device, fmt.Sprintf(
			"tcp and ((src host %[1]s and dst host %[2]s and dst port %[3]d and tcp[13] & 0x12 = 2)"+
				" or (src host %[2]s and src port %[3]d and dst host %[1]s and (tcp[13] & 6 != 0"+
				" or (tcp[13] & 0x17 = 0x10 and ip[2:2] - ((ip[0] & 15) << 2) - ((tcp[12] & 0xf0) >> 2) = 0))))",
			r.local, r.remote.IP, r.remote.Port))
		if err != nil {
			return nil, err
		}
		c = &resetCapture{handle: handle, flows: map[uint16]*resetFlow{}, wake: make(chan struct{})}
		captures[key] = c
		go c.run(key, uint16(r.remote.Port))
	}
	c.access.Lock()
	c.users++
	c.access.Unlock()
	return c, nil
}

func (c *resetCapture) release() {
	c.access.Lock()
	defer c.access.Unlock()
	c.users--
	c.used = time.Now()
}

func openCapture(device, filter string) (handle uintptr, err error) {
	name, err := windows.BytePtrFromString(device)
	if err != nil {
		return 0, err
	}
	var text [256]byte
	handle, _, _ = pcapCreate.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&text[0])))
	if handle == 0 {
		return 0, errors.New("Npcap can't open ", device, ": ", windows.ByteSliceToString(text[:]))
	}
	defer func() {
		if err != nil {
			pcapClose.Call(handle)
		}
	}()
	pcapInt(pcapSnaplen, handle, captureSnap)
	pcapInt(pcapTimeout, handle, capturePoll)
	pcapInt(pcapImmediate, handle, 1)
	if n := pcapInt(pcapActivate, handle); n < 0 {
		return 0, errors.New("Npcap can't open ", device, ": ", n, " ", captureErr(handle))
	}
	if pcapInt(pcapDatalink, handle) != 1 {
		return 0, errors.New("only for Ethernet and Wi-Fi, not ", device)
	}
	code, err := windows.BytePtrFromString(filter)
	if err != nil {
		return 0, err
	}
	var program struct {
		size uint32
		list uintptr
	}
	if pcapInt(pcapCompile, handle, uintptr(unsafe.Pointer(&program)), uintptr(unsafe.Pointer(code)), 1, 0xffffffff) != 0 {
		return 0, errors.New("Npcap can't compile the filter: ", captureErr(handle))
	}
	defer pcapFreeCode.Call(uintptr(unsafe.Pointer(&program)))
	if pcapInt(pcapSetFilter, handle, uintptr(unsafe.Pointer(&program))) != 0 {
		return 0, errors.New("Npcap can't set the filter: ", captureErr(handle))
	}
	return handle, nil
}

func captureErr(handle uintptr) string {
	r, _, _ := pcapGetErr.Call(handle)
	if r == 0 {
		return ""
	}
	return windows.BytePtrToString(*(**byte)(unsafe.Pointer(&r)))
}

// run reads until nobody used the capture for a while.
func (c *resetCapture) run(key string, port uint16) {
	defer pcapClose.Call(c.handle)
	for {
		var header *struct {
			_, _      int32 // the time
			size, all uint32
		}
		var data *byte
		n := pcapInt(pcapNext, c.handle, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)))
		if n == 1 {
			c.take(append([]byte(nil), unsafe.Slice(data, header.size)...), port)
			continue
		}
		captureAccess.Lock()
		c.access.Lock()
		if n < 0 && c.err == nil {
			c.err = errors.New("Npcap stopped: ", captureErr(c.handle))
			c.changed()
			delete(captures, key)
		}
		idle := c.users == 0 && (c.err != nil || time.Since(c.used) > captureIdle)
		if idle && captures[key] == c {
			delete(captures, key)
		}
		c.access.Unlock()
		captureAccess.Unlock()
		if idle {
			return
		}
		if n < 0 {
			time.Sleep(capturePoll * time.Millisecond)
		}
	}
}

func (c *resetCapture) changed() {
	close(c.wake)
	c.wake = make(chan struct{})
}

func (c *resetCapture) take(frame []byte, port uint16) {
	s, ok := parseSegment(frame)
	if !ok {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	from, to := s.ports()
	if s.flags&(flagSYN|flagACK) == flagSYN && to == port {
		if flow := c.flows[from]; flow != nil && flow.open.seq == s.seq {
			return // repeated
		}
		if len(c.flows) > 5000 {
			clear(c.flows)
		}
		c.flows[from] = &resetFlow{open: s}
		return
	}
	flow := c.flows[to]
	switch {
	case flow == nil:
		return
	case s.flags&flagRST != 0:
		flow.closed = true
	case s.flags&flagSYN != 0:
		if flow.answer.frame != nil {
			return
		}
		flow.answer = s
	default:
		flow.alive++
	}
	c.changed()
}

// wait returns the connection from the local port once ready is true for it, or false
// after limit.
func (c *resetCapture) wait(ctx context.Context, port uint16, limit time.Duration, ready func(*resetFlow) bool) (resetFlow, bool, error) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		c.access.Lock()
		var flow resetFlow
		if known := c.flows[port]; known != nil {
			flow = *known
		}
		wake, err := c.wake, c.err
		c.access.Unlock()
		if err != nil {
			return flow, false, err
		}
		if ready(&flow) {
			return flow, true, nil
		}
		select {
		case <-wake:
		case <-timer.C:
			return flow, false, nil
		case <-ctx.Done():
			return flow, false, ctx.Err()
		}
	}
}

func (c *resetCapture) forget(port uint16) {
	c.access.Lock()
	defer c.access.Unlock()
	delete(c.flows, port)
}

func (c *resetCapture) send(b []byte) error {
	if pcapInt(pcapSend, c.handle, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))) != 0 {
		return errors.New("Npcap can't send: ", captureErr(c.handle))
	}
	return nil
}

// resetLowers has how much lower than the first TTL works for a server.
var (
	resetLowersAccess sync.Mutex
	resetLowers       = map[string]int{}
)

func resetLowerOf(key string) int {
	resetLowersAccess.Lock()
	defer resetLowersAccess.Unlock()
	return resetLowers[key]
}

func setResetLower(key string, lower int) {
	resetLowersAccess.Lock()
	defer resetLowersAccess.Unlock()
	if len(resetLowers) > 1000 {
		clear(resetLowers)
	}
	resetLowers[key] = lower
}

// connect makes an attempt. With auto, ttl is only the first to try, and it goes lower
// each time that the server closes the connection.
func (r *resetRoute) connect(ctx context.Context, ttl int, auto bool, sockopt *SocketConfig) (net.Conn, error) {
	c, err := r.capture()
	if err != nil {
		return nil, err
	}
	defer c.release()
	key := fmt.Sprint(r.local, " ", r.remote, " ", ttl)
	first := 0
	if auto {
		first = resetLowerOf(key)
	}
	start := time.Now()
	for lower := first; ; lower++ {
		conn, err := r.attempt(ctx, c, max(ttl-lower, 1), sockopt)
		if err == nil {
			if lower != first {
				setResetLower(key, lower)
			}
			errors.LogInfo(ctx, "tcpReset: connected to ", r.remote, " in ", time.Since(start).Round(time.Millisecond))
			return conn, nil
		}
		if !auto || !goerrors.Is(err, errResetReached) {
			return nil, err
		}
		errors.LogDebugInner(ctx, err, "tcpReset: ", r.remote)
		if lower == resetLower || ttl-lower <= minHops {
			setResetLower(key, 0)
			return nil, err
		}
	}
}

func (r *resetRoute) attempt(ctx context.Context, c *resetCapture, ttl int, sockopt *SocketConfig) (conn net.Conn, err error) {
	conn, err = DialTCPControlled(ctx, r.local, r.remote.String(), sockopt, func(uintptr) error { return nil })
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			conn.Close()
			conn = nil
		}
	}()
	port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
	defer c.forget(port)
	flow, ok, err := c.wait(ctx, port, resetSeen, func(f *resetFlow) bool { return f.answer.frame != nil })
	if err != nil {
		return conn, err
	}
	if !ok {
		return conn, errors.New("Npcap doesn't show the connection")
	}
	seq, ack := flow.open.seq+1, flow.answer.seq+1
	if sockopt.TcpReset.Method == ResetSeq {
		ttl = 0
		seq += uint32(resetAheadMin + dice.Roll(resetAheadMax-resetAheadMin))
	}
	time.Sleep(resetGap)
	for range resetCopies {
		if err = c.send(flow.open.like(ttl, flagRST|flagACK, seq, ack)); err != nil {
			return conn, err
		}
		time.Sleep(resetGap / resetCopies)
	}
	if err = c.check(ctx, port, ttl, &flow, ack); err != nil {
		return conn, err
	}
	period := time.Duration(sockopt.TcpReset.KeepAlive) * time.Second
	err = conn.(*net.TCPConn).SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: period, Interval: period, Count: -1})
	return conn, err
}

// check asks the server whether it still has the connection.
func (c *resetCapture) check(ctx context.Context, port uint16, ttl int, flow *resetFlow, ack uint32) error {
	for range resetAliveTry {
		if err := c.send(flow.open.like(0, flagACK, flow.open.seq, ack)); err != nil {
			return err
		}
		now, ok, err := c.wait(ctx, port, resetAlive, func(f *resetFlow) bool { return f.closed || f.alive > flow.alive })
		if err != nil {
			return err
		}
		if ok && now.closed {
			return resetReached(ttl)
		}
		if ok {
			return nil
		}
	}
	return resetReached(ttl)
}
