package tls

import (
	"encoding/binary"
	goerrors "errors"
	"slices"
	"strconv"

	"github.com/GFW-knocker/Xray-core/common/dice"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	utls "github.com/refraction-networking/utls"
)

const (
	maxDecoyRecord = 1200 // fits in one segment
	// what the last of the three records has at least
	minDecoyRest = 16
)

type decoyPlan struct {
	size  int // of the record
	decoy []byte
	name  int // where the server name is in the message
	cuts  [2]int
	real  string
	ttl   int
}

func (p *decoyPlan) matches(b []byte) bool {
	at := recordHeader + p.name
	return len(b) == p.size && b[0] == 0x16 && string(b[at:at+len(p.real)]) == p.real
}

// sendDecoyBytes is a variable for the tests.
var sendDecoyBytes = sendDecoy

func (p *decoyPlan) send(c *spoofConn, b []byte) (fresh bool, err error) {
	b = splitRecord(b, p.cuts[:]...)
	first := len(p.decoy)
	if fresh, err := sendDecoyBytes(c.raw, p.decoy, b[:first], p.ttl, c.isIPv6(), c.pause); err != nil {
		var high ttlTooHigh
		if goerrors.As(err, &high) {
			c.hops().Reached(int(high))
		}
		return fresh, err
	}
	_, err = c.Conn.Write(b[first:])
	return false, err
}

// ttlTooHigh is the TTL of a decoy that got to the server.
type ttlTooHigh int

func (t ttlTooHigh) Error() string { return "the TTL " + strconv.Itoa(int(t)) + " is too high" }

func (c *spoofConn) isIPv6() bool {
	addr, ok := c.RemoteAddr().(*net.TCPAddr)
	return ok && addr.IP.To4() == nil
}

// hops is for a *net.TCPConn, which SpoofSNI made sure of.
func (c *spoofConn) hops() *internet.Hops {
	var src net.IP
	if addr, ok := c.LocalAddr().(*net.TCPAddr); ok {
		src = addr.IP
	}
	return internet.HopsTo(src, c.RemoteAddr().(*net.TCPAddr), c.sockopt)
}

// failed is for a handshake that failed.
func (c *spoofConn) failed() {
	if c.opt.Method == SpoofDecoy && c.opt.Ttl == 0 {
		c.hops().Renew()
	}
}

// planDecoy may rebuild the ClientHello of u.
func (c *spoofConn) planDecoy(u *utls.UConn) (*decoyPlan, error) {
	id := u.ClientHelloID
	if c.opt.Fingerprint != "" {
		fingerprint := GetFingerprint(c.opt.Fingerprint)
		if fingerprint == nil {
			return nil, errors.New("unknown fingerprint: ", c.opt.Fingerprint)
		}
		id = *fingerprint
	}
	decoy, err := decoyRecord(c.sni, id)
	if err != nil {
		return nil, err
	}
	plan := &decoyPlan{decoy: decoy}
	if err := plan.fit(u); err != nil {
		return nil, err
	}
	plan.ttl = int(c.opt.Ttl)
	if plan.ttl == 0 {
		hops, err := c.hops().Get(c.ctx)
		if err != nil {
			return nil, err
		}
		if plan.ttl = hops - int(c.opt.Margin); plan.ttl < 1 {
			return nil, errors.New("the server is only ", hops, " hops away")
		}
		errors.LogDebug(c.ctx, "sniSpoof: ", c.RemoteAddr(), " is ", hops, " hops away")
	}
	return plan, nil
}

// decoyRecord returns a ClientHello record for name.
func decoyRecord(name string, id utls.ClientHelloID) ([]byte, error) {
	u := utls.UClient(nil, &utls.Config{ServerName: name}, id)
	if err := u.BuildHandshakeState(); err != nil {
		return nil, err
	}
	extensions, err := smallExtensions(u.Extensions)
	if err != nil {
		return nil, err
	}
	u.Extensions = extensions
	if err := u.BuildHandshakeState(); err != nil {
		return nil, err
	}
	hello := u.HandshakeState.Hello.Raw
	record := binary.BigEndian.AppendUint16([]byte{0x16, 3, 1}, uint16(len(hello)))
	record = append(record, hello...)
	if len(record) > maxDecoyRecord {
		return nil, errors.New("the decoy is too long: ", len(record))
	}
	return record, nil
}

// fit makes the ClientHello of u longer than the decoy, with the server name in
// the part before the last cut.
func (p *decoyPlan) fit(u *utls.UConn) error {
	last := len(p.decoy) - 2*recordHeader
	start, end, err := helloServerName(u.HandshakeState.Hello.Raw)
	if err != nil {
		return err
	}
	extensions := slices.Clone(u.Extensions)
	if end > last {
		extensions = serverNameFirst(extensions)
	}
	if missing := last + minDecoyRest - len(u.HandshakeState.Hello.Raw); missing > 0 {
		extensions = padExtensions(extensions, missing)
	}
	if end > last || len(u.HandshakeState.Hello.Raw) < last+minDecoyRest {
		u.Extensions = extensions
		if err := u.BuildHandshakeState(); err != nil {
			return err
		}
		if start, end, err = helloServerName(u.HandshakeState.Hello.Raw); err != nil {
			return err
		}
	}
	hello := u.HandshakeState.Hello.Raw
	if end > last || len(hello) < last+minDecoyRest {
		return errors.New("the ClientHello doesn't fit the decoy")
	}
	p.size = recordHeader + len(hello)
	p.name, p.real = start, string(hello[start:end])
	p.cuts = [2]int{(start + end) / 2, last}
	return nil
}

// serverNameFirst moves the server_name extension to the front, after a GREASE one.
func serverNameFirst(extensions []utls.TLSExtension) []utls.TLSExtension {
	at := slices.IndexFunc(extensions, func(e utls.TLSExtension) bool { _, ok := e.(*utls.SNIExtension); return ok })
	if at < 0 {
		return extensions
	}
	name := extensions[at]
	extensions = slices.Delete(extensions, at, at+1)
	front := 0
	if len(extensions) > 0 {
		if _, ok := extensions[0].(*utls.UtlsGREASEExtension); ok {
			front = 1
		}
	}
	return slices.Insert(extensions, front, name)
}

// padExtensions adds at least size bytes of padding in place of what was there.
func padExtensions(extensions []utls.TLSExtension, size int) []utls.TLSExtension {
	extensions = slices.DeleteFunc(extensions, func(e utls.TLSExtension) bool {
		old, ok := e.(*utls.UtlsPaddingExtension)
		if ok {
			size += old.Len()
		}
		return ok
	})
	at := len(extensions)
	if at > 0 {
		if _, ok := extensions[at-1].(utls.PreSharedKeyExtension); ok {
			at-- // has to stay the last
		}
	}
	return slices.Insert(extensions, at, utls.TLSExtension(&utls.GenericExtension{Id: extPadding, Data: make([]byte, size+dice.Roll(32))}))
}

// helloServerName returns where the server name is in a ClientHello message.
func helloServerName(hello []byte) (start, end int, err error) {
	at, _, err := helloExtensions(hello)
	if err != nil {
		return 0, 0, err
	}
	for at < len(hello) {
		size := int(binary.BigEndian.Uint16(hello[at+2:]))
		if binary.BigEndian.Uint16(hello[at:]) == extServerName && size > 5 {
			return at + 9, at + 4 + size, nil
		}
		at += 4 + size
	}
	return 0, 0, errors.New("the ClientHello has no server name")
}

// splitRecord cuts the message of a handshake record at cuts into several records.
func splitRecord(record []byte, cuts ...int) []byte {
	message := record[recordHeader:]
	split := make([]byte, 0, len(record)+len(cuts)*recordHeader)
	from := 0
	for _, to := range append(slices.Clone(cuts), len(message)) {
		split = append(split, record[:3]...)
		split = binary.BigEndian.AppendUint16(split, uint16(to-from))
		split = append(split, message[from:to]...)
		from = to
	}
	return split
}
