package quic

import (
	"github.com/GFW-knocker/Xray-core/common/bytespool"
)

func getBuffer() []byte {
	return bytespool.Alloc(2048)
}

func putBuffer(p []byte) {
	bytespool.Free(p)
}
