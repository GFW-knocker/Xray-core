//go:build windows

package tls

import (
	"syscall"
	"time"
	"unsafe"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"golang.org/x/sys/windows"
)

func ttlOption(ipv6 bool) (level, option int) {
	if ipv6 {
		return windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS
	}
	return windows.IPPROTO_IP, windows.IP_TTL
}

func setTTL(fd uintptr, ipv6 bool, ttl int) error {
	level, option := ttlOption(ipv6)
	return windows.SetsockoptInt(windows.Handle(fd), level, option, ttl)
}

// pendingSend is in memory of its own, because the system uses it until the send
// completes.
type pendingSend struct {
	overlapped windows.Overlapped
	data       [maxDecoyRecord]byte
}

// sendDecoy sends decoy and real, which have the same length. fresh is true if
// nothing was sent when it fails.
func sendDecoy(raw syscall.RawConn, decoy, real []byte, ttl int, ipv6 bool, pause func() error) (fresh bool, err error) {
	if len(decoy) != len(real) || len(decoy) > maxDecoyRecord {
		return true, errors.New("bad length: ", len(decoy), " and ", len(real))
	}
	mem, err := windows.VirtualAlloc(0, unsafe.Sizeof(pendingSend{}), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return true, errors.New("VirtualAlloc failed").Base(err)
	}
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		windows.VirtualFree(mem, 0, windows.MEM_RELEASE)
		return true, errors.New("CreateEvent failed").Base(err)
	}
	free := func() {
		windows.CloseHandle(event)
		windows.VirtualFree(mem, 0, windows.MEM_RELEASE)
	}
	pending := *(**pendingSend)(unsafe.Pointer(&mem))
	copy(pending.data[:], decoy)
	// the low bit keeps the completion from Go's completion port
	pending.overlapped.HEvent = event | 1

	control := func(f func(s windows.Handle) error) error {
		var err error
		if cerr := raw.Control(func(fd uintptr) { err = f(windows.Handle(fd)) }); cerr != nil {
			return cerr
		}
		return err
	}
	level, option := ttlOption(ipv6)
	var normal, buffer int
	restore := func(s windows.Handle) error {
		// a buffer that was set once no longer grows by itself
		windows.SetsockoptInt(s, windows.SOL_SOCKET, windows.SO_SNDBUF, max(buffer, 256<<10))
		return windows.SetsockoptInt(s, level, option, normal)
	}
	var serr error
	if err := control(func(s windows.Handle) (err error) {
		if normal, err = windows.GetsockoptInt(s, level, option); err != nil {
			return err
		}
		if buffer, err = windows.GetsockoptInt(s, windows.SOL_SOCKET, windows.SO_SNDBUF); err != nil {
			return err
		}
		if err = windows.SetsockoptInt(s, windows.SOL_SOCKET, windows.SO_SNDBUF, 0); err != nil {
			return err
		}
		if err = windows.SetsockoptInt(s, level, option, ttl); err != nil {
			restore(s)
			return err
		}
		var sent uint32
		buf := windows.WSABuf{Len: uint32(len(decoy)), Buf: &pending.data[0]}
		serr = windows.WSASend(s, &buf, 1, &sent, 0, &pending.overlapped, nil)
		if serr != nil && serr != windows.ERROR_IO_PENDING {
			restore(s)
			return serr
		}
		return nil
	}); err != nil {
		free()
		return true, errors.New("can't send with a TTL").Base(err)
	}
	defer func() {
		go func() {
			// it completes when the data is acknowledged or the socket is closed;
			// waiting for that in the system would take a thread
			for {
				if state, _ := windows.WaitForSingleObject(event, 0); state != uint32(windows.WAIT_TIMEOUT) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			free()
		}()
	}()

	if err := pause(); err != nil {
		return false, err
	}
	copy(pending.data[:], real)
	if err := control(restore); err != nil {
		return false, errors.New("can't restore the TTL").Base(err)
	}
	if state, _ := windows.WaitForSingleObject(event, 0); state == windows.WAIT_OBJECT_0 {
		return false, errors.New("the TTL ", ttl, " is too high")
	}
	return false, nil
}
