//go:build linux

package tls

import (
	"syscall"
	"time"
	"unsafe"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"golang.org/x/sys/unix"
)

func ttlOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func setTTL(fd uintptr, ipv6 bool, ttl int) error {
	level, option := ttlOption(ipv6)
	return unix.SetsockoptInt(int(fd), level, option, ttl)
}

// sendDecoy sends decoy and real, which have the same length. fresh is true if
// nothing was sent when it fails.
func sendDecoy(raw syscall.RawConn, decoy, real []byte, ttl int, ipv6 bool, pause func() error) (fresh bool, err error) {
	size := unix.Getpagesize()
	if len(decoy) != len(real) || len(decoy) > size {
		return true, errors.New("bad length: ", len(decoy), " and ", len(real))
	}
	// shared, for a fork must not separate it from the socket's
	page, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_ANONYMOUS)
	if err != nil {
		return true, errors.New("mmap failed").Base(err)
	}
	defer unix.Munmap(page)
	copy(page, decoy)
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC); err != nil {
		return true, errors.New("pipe failed").Base(err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	vec := unix.Iovec{Base: &page[0]}
	vec.SetLen(len(decoy))
	if n, err := unix.Vmsplice(pipe[1], []unix.Iovec{vec}, 0); err != nil || n != len(decoy) {
		return true, errors.New("vmsplice took ", n, " bytes").Base(err)
	}

	control := func(f func(fd int) error) error {
		var err error
		if cerr := raw.Control(func(fd uintptr) { err = f(int(fd)) }); cerr != nil {
			return cerr
		}
		return err
	}
	var normal int
	if err := control(func(fd int) (err error) {
		level, option := ttlOption(ipv6)
		if normal, err = unix.GetsockoptInt(fd, level, option); err != nil {
			return err
		}
		return setTTL(uintptr(fd), ipv6, ttl)
	}); err != nil {
		return true, errors.New("can't set the TTL").Base(err)
	}
	restore := func() error {
		return control(func(fd int) error { return setTTL(uintptr(fd), ipv6, normal) })
	}

	sent := 0
	werr := raw.Write(func(fd uintptr) bool {
		for sent < len(decoy) {
			n, serr := unix.Splice(pipe[0], nil, int(fd), nil, len(decoy)-sent, unix.SPLICE_F_NONBLOCK)
			if serr == unix.EINTR {
				continue
			}
			if serr == unix.EAGAIN {
				return false
			}
			if err = serr; err != nil || n == 0 {
				return true
			}
			sent += int(n)
		}
		return true
	})
	if werr != nil {
		err = werr
	}
	if err != nil || sent < len(decoy) {
		restore()
		return sent == 0, errors.New("splice took ", sent, " bytes").Base(err)
	}

	// The page is in use until the packet has left.
	for deadline := time.Now().Add(time.Second); ; time.Sleep(time.Millisecond) {
		queued := false
		if err := control(func(fd int) error { queued = stillQueued(fd); return nil }); err != nil {
			return false, err
		}
		if !queued {
			break
		}
		if time.Now().After(deadline) {
			return false, errors.New("the decoy stays in the send queue")
		}
	}
	if err := pause(); err != nil {
		return false, err
	}
	copy(page, real)
	if err := restore(); err != nil {
		return false, errors.New("can't restore the TTL").Base(err)
	}
	return false, control(func(fd int) error {
		if info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info.Unacked == 0 {
			return errors.New("the TTL ", ttl, " is too high")
		}
		return nil
	})
}

// stillQueued reports whether the socket has data that no device took yet.
func stillQueued(fd int) bool {
	if info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO); err == nil && info.Notsent_bytes > 0 {
		return true
	}
	var mem [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(mem))
	_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
		uintptr(unsafe.Pointer(&mem)), uintptr(unsafe.Pointer(&size)), 0)
	return errno == 0 && mem[unix.SK_MEMINFO_WMEM_ALLOC] > 0
}
