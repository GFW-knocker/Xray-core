package tls

import (
	"encoding/binary"
	"slices"

	"github.com/GFW-knocker/Xray-core/common/dice"
	"github.com/GFW-knocker/Xray-core/common/errors"
	utls "github.com/refraction-networking/utls"
)

const (
	// MaxSpoofName keeps ghostCarrier below 256 bytes.
	MaxSpoofName = 200

	ghostCount     = 5
	maxGhostRecord = 1300 // fits in one segment

	extServerName = 0x0000
	extPadding    = 0x0015

	recordHeader = 5
)

var ghostTail = []byte{0x17, 0x03, 0x03, 0x00, 0x00}

type ghostPlan struct {
	size  int // of the record
	at    int
	bytes [ghostCount]byte
}

// matches reports whether p is the record that the plan was made for.
func (p *ghostPlan) matches(b []byte) bool {
	return len(b) == p.size && b[0] == 0x16 && slices.Equal(b[len(b)-ghostCount:], ghostTail)
}

// ghostCarrier returns the content of the first extension.
func ghostCarrier(name string, skip int) []byte {
	b := []byte{0, 0, 0}
	b = binary.BigEndian.AppendUint16(b, extServerName)
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)+5))
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)+3))
	b = append(b, 0) // host_name
	b = binary.BigEndian.AppendUint16(b, uint16(len(name)))
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, extPadding)
	return binary.BigEndian.AppendUint16(b, uint16(skip))
}

// planGhost rebuilds the ClientHello of u for name.
func planGhost(u *utls.UConn, name string) (*ghostPlan, error) {
	extensions, err := smallExtensions(u.Extensions)
	if err != nil {
		return nil, err
	}
	first, used, err := helloExtensions(u.HandshakeState.Hello.Raw)
	if err != nil {
		return nil, err
	}
	// GREASE values: a server must ignore them, and refuses one that comes twice.
	spare := make([]uint16, 0, 16)
	for i := uint16(0); i < 16; i++ {
		if v := i<<12 | 0x0a00 | i<<4 | 0x0a; !used[v] {
			spare = append(spare, v)
		}
	}
	if len(spare) < 2 {
		return nil, errors.New("no spare extension type")
	}
	i := dice.Roll(len(spare))
	carrier := &utls.GenericExtension{Id: spare[i], Data: ghostCarrier(name, 0)}
	hidden := spare[(i+1)%len(spare)]
	padding := &utls.GenericExtension{Id: extPadding, Data: append(make([]byte, dice.Roll(32)), ghostTail...)}

	u.Extensions = slices.Concat([]utls.TLSExtension{carrier}, extensions, []utls.TLSExtension{padding})
	if err := u.BuildHandshakeState(); err != nil {
		return nil, err
	}
	plan := &ghostPlan{
		size:  recordHeader + len(u.HandshakeState.Hello.Raw),
		at:    recordHeader + first + 2,
		bytes: [ghostCount]byte{0, 0, byte(hidden >> 8), byte(hidden), 0},
	}
	if plan.size > maxGhostRecord {
		return nil, errors.New("the ClientHello is too long: ", plan.size)
	}
	carried := plan.at + 2 + len(carrier.Data) + ghostCount
	carrier.Data = ghostCarrier(name, plan.size-carried)
	return plan, u.BuildHandshakeState()
}

// smallExtensions returns a copy without post-quantum key shares, padding and PSK.
func smallExtensions(extensions []utls.TLSExtension) ([]utls.TLSExtension, error) {
	small := make([]utls.TLSExtension, 0, len(extensions))
	dropped := map[utls.CurveID]bool{
		utls.X25519MLKEM768:        true,
		utls.X25519Kyber768Draft00: true,
	}
	shares, tooLong := 0, 0
	for _, extension := range extensions {
		switch e := extension.(type) {
		case *utls.UtlsPaddingExtension, utls.PreSharedKeyExtension:
			continue
		case *utls.KeyShareExtension:
			kept := &utls.KeyShareExtension{}
			for _, share := range e.KeyShares {
				if len(share.Data) > 200 {
					dropped[share.Group] = true
					tooLong++
					continue
				}
				if len(share.Data) > 1 { // else GREASE
					shares++
				}
				kept.KeyShares = append(kept.KeyShares, share)
			}
			extension = kept
		}
		small = append(small, extension)
	}
	if shares == 0 && tooLong > 0 {
		return nil, errors.New("the fingerprint has only post-quantum key shares")
	}
	// A server that prefers a group without a share would ask for it.
	for i, extension := range small {
		if e, ok := extension.(*utls.SupportedCurvesExtension); ok {
			small[i] = &utls.SupportedCurvesExtension{Curves: slices.DeleteFunc(slices.Clone(e.Curves), func(id utls.CurveID) bool { return dropped[id] })}
		}
	}
	return small, nil
}

// helloExtensions returns where the first extension of a ClientHello message is,
// and the types of all.
func helloExtensions(hello []byte) (first int, types map[uint16]bool, err error) {
	bad := errors.New("can't parse the ClientHello")
	at := 4 + 2 + 32 // header, version, random
	skip := func(size int) bool {
		if len(hello) < at+size {
			return false
		}
		n := int(hello[at])
		if size == 2 {
			n = int(binary.BigEndian.Uint16(hello[at:]))
		}
		at += size + n
		return true
	}
	if !skip(1) || !skip(2) || !skip(1) || len(hello) < at+2 { // session ID, cipher suites, compression
		return 0, nil, bad
	}
	first = at + 2
	types = map[uint16]bool{}
	for at = first; at < len(hello); {
		if len(hello) < at+4 {
			return 0, nil, bad
		}
		types[binary.BigEndian.Uint16(hello[at:])] = true
		at += 2
		skip(2)
	}
	if at != len(hello) {
		return 0, nil, bad
	}
	return first, types, nil
}

// sendGhost sends the record p by plan.
func (c *spoofConn) sendGhost(p []byte, plan *ghostPlan) (int, error) {
	head := append(slices.Clone(p[:plan.at]), plan.bytes[0])
	if n, err := sendGhostBytes(c.raw, head); err != nil {
		if n > 0 {
			return 0, errors.New("sniSpoof: sent ", n, " of ", len(head), " bytes").Base(err)
		}
		if err := c.unspoofed(err); err != nil {
			return 0, err
		}
		return c.Conn.Write(p)
	}
	for _, b := range plan.bytes[1:] {
		if err := c.pause(); err != nil {
			return 0, err
		}
		if _, err := sendGhostBytes(c.raw, []byte{b}); err != nil {
			return 0, errors.New("sniSpoof: failed to send").Base(err)
		}
	}
	tail := len(p) - ghostCount
	for _, part := range [][]byte{p[plan.at:tail], p[tail:]} {
		if err := c.pause(); err != nil {
			return 0, err
		}
		if _, err := c.Conn.Write(part); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}
