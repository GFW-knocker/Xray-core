package internet

import (
	"context"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"golang.org/x/sys/unix"
)

const (
	resetData = 1300 // bytes, in one segment
	// bytes of one step on the loopback, of which the kernel may take less
	resetStep = 16000
	// the TTL of what neither end needs
	resetNearTTL  = 1
	resetReplyTTL = 3
	resetMinTTL   = 2

	// one unit of the sequence clock
	resetTick = 64 * time.Nanosecond
	// how early the two sockets of an attempt begin, and what they may be late
	resetFirst = 100 * time.Microsecond
	resetSpare = 10 * time.Microsecond
	resetLate  = 25 * time.Microsecond
	resetSlow  = 400 * time.Microsecond
	// what is left for the last calls before that
	resetSpace = 200 * time.Microsecond
	resetLong  = 20 * time.Millisecond
	// where in a millisecond the attempt ends, and what it may be off
	resetPhase = 300 * time.Microsecond
	resetOff   = 100 * time.Microsecond
	resetTries = 30

	resetReply  = 900 * time.Millisecond
	resetRepeat = time.Second
	resetEnd    = 3 * time.Second
	// when the spare socket is closed: after the usual repeat, or before the answer
	// to one's own
	resetAfter  = 35 * time.Millisecond
	resetBefore = 12 * time.Millisecond
	// how soon the other one has to be up then: a part of the round trip
	resetUpPart = 4
	resetUpMin  = 8 * time.Millisecond
	resetUpMax  = 25 * time.Millisecond

	resetPoll = 500 * time.Microsecond
)

// resetSupported checks once what the kernel allows.
var resetSupported = sync.OnceValue(func() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_FASTOPEN_NO_COOKIE, 1); err != nil {
		return errors.New("the kernel is too old").Base(err)
	}
	if err := unix.BindToDevice(fd, "lo"); err != nil {
		return errors.New("the kernel doesn't let this user bind to an interface").Base(err)
	}
	return nil
})

// fdConn is a socket for the controllers.
type fdConn int

func (c fdConn) Control(f func(fd uintptr)) error { f(uintptr(c)); return nil }

func (c fdConn) Read(func(fd uintptr) bool) error { return syscall.EINVAL }

func (c fdConn) Write(func(fd uintptr) bool) error { return syscall.EINVAL }

func resetControl(fd int, network, address string, mark int32) error {
	for _, ctl := range Controllers {
		if err := ctl(network, address, fdConn(fd)); err != nil {
			return errors.New("failed to apply external controller").Base(err)
		}
	}
	if mark != 0 {
		return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark))
	}
	return nil
}

// find fills in the local address and the interface.
func (r *resetRoute) find(sockopt *SocketConfig) error {
	r.device = sockopt.Interface
	if r.local == nil {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := resetControl(fd, "udp4", r.remote.String(), sockopt.Mark); err != nil {
			return err
		}
		if r.device != "" {
			if err := unix.BindToDevice(fd, r.device); err != nil {
				return err
			}
		}
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: r.remote.Port, Addr: [4]byte(r.remote.IP.To4())}); err != nil {
			return err
		}
		name, err := unix.Getsockname(fd)
		if err != nil {
			return err
		}
		local := name.(*unix.SockaddrInet4).Addr
		r.local = net.IP(local[:])
	}
	if r.device == "" {
		device, err := deviceOf(netip.AddrFrom4([4]byte(r.local.To4())))
		if err != nil {
			return err
		}
		r.device = device
	}
	if r.device == "lo" {
		return errors.New("not for a local server")
	}
	return nil
}

// deviceOf returns the interface that has the address ip. Android doesn't let apps use
// what net.Interfaces does.
func deviceOf(ip netip.Addr) (string, error) {
	type request struct {
		name   [unix.IFNAMSIZ]byte
		family uint16
		port   uint16
		addr   [4]byte
		_      [2*unsafe.Sizeof(uintptr(0)) + 8 - 8]byte
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	list := make([]request, 128)
	conf := struct {
		size int32
		list *request
	}{int32(unsafe.Sizeof(request{})) * int32(len(list)), &list[0]}
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGIFCONF, uintptr(unsafe.Pointer(&conf))); errno != 0 {
		return "", errors.New("can't list the interfaces").Base(errno)
	}
	for _, item := range list[:int(conf.size)/int(unsafe.Sizeof(request{}))] {
		if item.family == unix.AF_INET && netip.AddrFrom4(item.addr) == ip {
			return unix.ByteSliceToString(item.name[:]), nil
		}
	}
	return "", errors.New("no interface has the address ", ip)
}

func rawAddr(ip [4]byte, port int) *unix.RawSockaddrInet4 {
	sa := &unix.RawSockaddrInet4{Family: unix.AF_INET, Addr: ip}
	p := (*[2]byte)(unsafe.Pointer(&sa.Port))
	p[0], p[1] = byte(port>>8), byte(port)
	return sa
}

func rawConnect(fd int, sa *unix.RawSockaddrInet4) syscall.Errno {
	_, _, errno := unix.RawSyscall(unix.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(sa)), unix.SizeofSockaddrInet4)
	return errno
}

// rawOpen connects with data, and returns how much of it went out.
func rawOpen(fd int, data []byte, sa *unix.RawSockaddrInet4) (int, syscall.Errno) {
	n, _, errno := unix.RawSyscall6(unix.SYS_SENDTO, uintptr(fd), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		unix.MSG_FASTOPEN|unix.MSG_DONTWAIT, uintptr(unsafe.Pointer(sa)), unix.SizeofSockaddrInet4)
	if errno != 0 {
		return 0, errno
	}
	return int(n), 0
}

func spinUntil(t int64) int64 {
	for {
		if now := time.Now().UnixNano(); now >= t {
			return now
		}
	}
}

// resetPair are the two sockets of an attempt, which have the same addresses.
type resetPair struct {
	conn, spare int
	ttl         int // the usual one
	started     time.Time
}

func (p *resetPair) close() {
	for _, fd := range []*int{&p.spare, &p.conn} {
		if *fd >= 0 {
			unix.Close(*fd)
			*fd = -1
		}
	}
}

// freePort returns a local port that is not in use. The sockets have to bind to its
// number, for they lose one that the system picks.
func (r *resetRoute) freePort() (int, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte(r.local.To4())}); err != nil {
		return 0, err
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		return 0, err
	}
	return name.(*unix.SockaddrInet4).Port, nil
}

// open makes the sockets.
func (r *resetRoute) open(mark int32) (p *resetPair, err error) {
	port, err := r.freePort()
	if err != nil {
		return nil, err
	}
	p = &resetPair{conn: -1, spare: -1}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	for _, fd := range []*int{&p.conn, &p.spare} {
		if *fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0); err != nil {
			return p, err
		}
		if err = resetControl(*fd, "tcp4", r.remote.String(), mark); err != nil {
			return p, err
		}
		if p.ttl, err = unix.GetsockoptInt(*fd, unix.IPPROTO_IP, unix.IP_TTL); err != nil {
			return p, err
		}
		for _, o := range [][3]int{
			{unix.SOL_SOCKET, unix.SO_REUSEADDR, 1},
			{unix.IPPROTO_TCP, unix.TCP_NODELAY, 1},
			{unix.IPPROTO_TCP, unix.TCP_FASTOPEN_NO_COOKIE, 1},
			{unix.IPPROTO_IP, unix.IP_MINTTL, resetMinTTL},
			{unix.IPPROTO_IP, unix.IP_TTL, resetNearTTL},
		} {
			if err = unix.SetsockoptInt(*fd, o[0], o[1], o[2]); err != nil {
				return p, err
			}
		}
		if err = unix.Bind(*fd, &unix.SockaddrInet4{Port: port, Addr: [4]byte(r.local.To4())}); err != nil {
			return p, err
		}
	}
	err = unix.SetsockoptLinger(p.spare, unix.SOL_SOCKET, unix.SO_LINGER, &unix.Linger{Onoff: 1})
	return p, err
}

// start connects both sockets, which has to be in step with the clock. It returns
// false if it was not.
func (r *resetRoute) start(p *resetPair) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const ms = int64(time.Millisecond)

	data := make([]byte, resetStep)
	remote := rawAddr([4]byte(r.remote.IP.To4()), r.remote.Port)
	none := &unix.RawSockaddrInet4{Family: unix.AF_UNSPEC}
	loop := rawAddr([4]byte{127, 0, 0, 1}, 9)

	var mono unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &mono); err != nil {
		return false, err
	}
	offset := mono.Nano() - time.Now().UnixNano()

	begin := time.Now().UnixNano()
	if _, errno := rawOpen(p.conn, data[:resetData], remote); errno == unix.EOPNOTSUPP {
		return false, errors.New("TCP Fast Open is off").Base(errResetSystem)
	} else if errno != 0 {
		return false, errors.New("can't connect with data").Base(errno)
	}
	if time.Now().UnixNano()-begin > int64(resetSlow) {
		return false, nil
	}
	rawConnect(p.conn, none)
	aim := begin + int64((resetData/2+3)*resetTick-resetSpare)
	for {
		now := time.Now().UnixNano()
		if now-begin > int64(resetLong) {
			return false, nil
		}
		size := resetStep
		if aim-now > int64(resetSpace+resetFirst) {
			off := (int64(resetPhase) - (aim+offset)%ms + ms) % ms
			if off < int64(resetOff) || off > ms-int64(resetOff) {
				break
			}
			size = min(size, max(int(off/int64(resetTick))-3, 1))
		}
		n, errno := rawOpen(p.conn, data[:size], loop)
		if errno != 0 {
			return false, errors.New("can't use the loopback").Base(errno)
		}
		rawConnect(p.conn, none)
		aim += int64(n+3) * int64(resetTick)
	}
	if err := SetTTL(uintptr(p.conn), false, p.ttl); err != nil {
		return false, err
	}
	if err := unix.BindToDevice(p.conn, r.device); err != nil {
		return false, errors.New("can't bind to ", r.device, ": ", err).Base(errResetSystem)
	}
	if first := aim - int64(resetFirst-resetSpare); spinUntil(first) > first+int64(resetLate)/3 {
		return false, nil
	}
	if errno := rawConnect(p.conn, remote); errno != unix.EINPROGRESS {
		return false, errors.New("connect failed").Base(errno)
	}
	p.started = time.Now()
	if spinUntil(aim) > aim+int64(resetLate) {
		return false, nil
	}
	rawOpen(p.spare, data[:resetData], remote)
	return true, nil
}

func (r *resetRoute) attempt(ctx context.Context, index, ttl int, sockopt *SocketConfig) (conn net.Conn, err error) {
	if err := resetSleep(ctx, time.Duration(index)*resetStagger); err != nil {
		return nil, err
	}
	var p *resetPair
	for try := 1; ; try++ {
		p, err = r.open(sockopt.Mark)
		if err != nil {
			return nil, err
		}
		ok, err := r.start(p)
		if ok {
			break
		}
		p.close()
		if err != nil {
			return nil, err
		}
		if try == resetTries {
			return nil, errors.New("the system is too busy")
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	defer p.close()
	if err := p.finish(ctx, index%3 == 0, ttl, sockopt); err != nil {
		return nil, err
	}

	// what applies to a connection that is up
	options := &SocketConfig{
		TcpCongestion:  sockopt.TcpCongestion,
		TcpWindowClamp: sockopt.TcpWindowClamp,
		TcpUserTimeout: sockopt.TcpUserTimeout,
		CustomSockopt:  sockopt.CustomSockopt,
	}
	if err := applyOutboundSocketOptions("tcp4", r.remote.String(), uintptr(p.conn), options); err != nil {
		errors.LogInfoInner(ctx, err, "failed to apply socket options")
	}
	file := os.NewFile(uintptr(p.conn), "tcpreset")
	p.conn = -1
	defer file.Close()
	conn, err = net.FileConn(file)
	if err != nil {
		return nil, err
	}
	if err := conn.(*net.TCPConn).SetKeepAliveConfig(resetKeepAlive(sockopt)); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func resetKeepAlive(sockopt *SocketConfig) net.KeepAliveConfig {
	period := time.Duration(sockopt.TcpReset.KeepAlive) * time.Second
	return net.KeepAliveConfig{Enable: true, Idle: period, Interval: period, Count: -1}
}

func resetSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func resetInfo(fd int) (*unix.TCPInfo, error) {
	return unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
}

// finish leaves conn as the only one of the two, and connected. own is whether to go
// by its own repeat.
func (p *resetPair) finish(ctx context.Context, own bool, ttl int, sockopt *SocketConfig) error {
	last := ttl
	if sockopt.TcpReset.Method == ResetSeq {
		ttl, last = resetReplyTTL, p.ttl
	}
	if err := SetTTL(uintptr(p.spare), false, ttl); err != nil {
		return err
	}
	var info *unix.TCPInfo
	var err error
	for {
		if info, err = resetInfo(p.spare); err != nil {
			return err
		}
		if info.State == unix.BPF_TCP_ESTABLISHED {
			break
		}
		if info.State != unix.BPF_TCP_SYN_SENT || time.Since(p.started) > resetReply {
			return errors.New("no answer")
		}
		if err := resetSleep(ctx, resetPoll); err != nil {
			return err
		}
	}
	up := time.Now()
	rtt := up.Sub(p.started)
	segments := info.Segs_in

	end := up.Add(resetRepeat + resetAfter)
	if own {
		end = up.Add(resetEnd)
	}
	for repeated := false; time.Now().Before(end); {
		if err := resetSleep(ctx, resetPoll); err != nil {
			return err
		}
		if info, err = resetInfo(p.spare); err != nil {
			return err
		}
		if info.Segs_in != segments {
			return errors.New("the repeated answer came too early")
		}
		if own && !repeated {
			if info, err = resetInfo(p.conn); err != nil {
				return err
			}
			if info.Total_retrans > 0 {
				repeated = true
				end = time.Now().Add(rtt - resetBefore)
			}
		}
	}
	if err := SetTTL(uintptr(p.spare), false, last); err != nil {
		return err
	}
	unix.Close(p.spare)
	p.spare = -1

	limit := min(max(rtt/resetUpPart, resetUpMin), resetUpMax)
	for closed := time.Now(); ; {
		if info, err = resetInfo(p.conn); err != nil {
			return err
		}
		if info.State == unix.BPF_TCP_ESTABLISHED {
			break
		}
		if info.State != unix.BPF_TCP_SYN_SENT {
			return errors.New("the connection was closed")
		}
		if time.Since(closed) > limit {
			return errors.New("the repeated answer came too late")
		}
		if err := resetSleep(ctx, resetPoll); err != nil {
			return err
		}
	}
	return unix.SetsockoptInt(p.conn, unix.IPPROTO_IP, unix.IP_MINTTL, 0)
}
