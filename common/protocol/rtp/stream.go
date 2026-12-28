// Package rtp builds RTP packets, RFC 3550, and SRTP packets, RFC 3711.
package rtp

import (
	"crypto/rand"
	"encoding/binary"
	"sync"

	"github.com/GFW-knocker/Xray-core/common/crypto"
)

// MinRun is the least number of packets to send of a stream. A source only counts as
// valid after some packets with consecutive sequence numbers, RFC 3550 A.1.
const MinRun = 3

const (
	version  = 2 << 6
	extended = 1 << 4

	// G.711, 20 ms of 8000 Hz
	typePCMU  = 0
	stepPCMU  = 160
	bytesPCMU = 160

	// Opus as browsers number it, 20 ms of 48000 Hz
	typeOpus = 111
	stepOpus = 960

	tagSize = 10 // AES_CM_128_HMAC_SHA1_80
)

// Stream is one source of audio. Its packets have consecutive sequence numbers, and
// random bytes where the audio would be.
type Stream struct {
	secure bool

	mu        sync.Mutex
	sequence  uint16
	timestamp uint32
	source    [4]byte
	level     byte
}

// NewStream returns a stream of RTP with G.711, or, if secure, of SRTP with Opus as a
// browser sends it. It returns nil if there is no randomness.
func NewStream(secure bool) *Stream {
	var b [11]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil
	}
	s := &Stream{
		secure:    secure,
		sequence:  binary.BigEndian.Uint16(b[:]) >> 1, // RFC 3711 3.3.1: away from the wrap
		timestamp: binary.BigEndian.Uint32(b[2:]),
		level:     b[10],
	}
	copy(s.source[:], b[6:])
	return s
}

// Next returns the next packet, or nil if there is no randomness.
func (s *Stream) Next() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()

	first, kind, step, size := byte(version), byte(typePCMU), uint32(stepPCMU), bytesPCMU
	if s.secure {
		first, kind, step = version|extended, typeOpus, stepOpus
		size = int(crypto.RandBetween(60, 120)) + tagSize
	}
	p := make([]byte, 0, 20+size)
	p = append(p, first, kind)
	p = binary.BigEndian.AppendUint16(p, s.sequence)
	p = binary.BigEndian.AppendUint32(p, s.timestamp)
	p = append(p, s.source[:]...)
	if s.secure {
		// RFC 8285, one-byte headers: the audio level, RFC 6464, and padding
		p = append(p, 0xBE, 0xDE, 0, 1, 1<<4, s.level, 0, 0)
	}
	n := len(p)
	p = p[:n+size]
	if _, err := rand.Read(p[n:]); err != nil {
		return nil
	}
	s.sequence++
	s.timestamp += step
	return p
}
