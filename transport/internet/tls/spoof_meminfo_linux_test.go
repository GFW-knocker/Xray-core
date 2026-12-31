package tls

import (
	"testing"
	"unsafe"

	"github.com/GFW-knocker/Xray-core/common"
	"golang.org/x/sys/unix"
)

func TestGetMeminfo(t *testing.T) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	common.Must(err)
	defer unix.Close(fd)
	var mem [unix.SK_MEMINFO_VARS]uint32
	size := uint32(unsafe.Sizeof(mem))
	if errno := getMeminfo(fd, unsafe.Pointer(&mem), &size); errno != 0 {
		t.Fatal(errno)
	}
	if mem[unix.SK_MEMINFO_SNDBUF] == 0 {
		t.Error("no send buffer: ", mem)
	}
}
