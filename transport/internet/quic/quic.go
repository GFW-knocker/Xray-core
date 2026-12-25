package quic

//go:generate go run github.com/GFW-knocker/Xray-core/common/errors/errorgen

// Here is some modification needs to be done before update quic vendor.
// * use bytespool in buffer_pool.go
// * set MaxReceivePacketSize to 1452 - 32 (16 bytes auth, 16 bytes head)
//
//

const internalDomain = "quic.internal.example.com"
