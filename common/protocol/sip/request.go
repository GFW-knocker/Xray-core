// Package sip builds SIP messages, RFC 3261.
package sip

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"

	"github.com/GFW-knocker/Xray-core/common/crypto"
)

// OptionsRequest returns a question for what a server can do, RFC 3261 11, as phones
// send it to keep in touch. The names, addresses and IDs are new each time.
func OptionsRequest() []byte {
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil
	}
	id := hex.EncodeToString(b[:])
	host := fmt.Sprintf("10.%d.%d.%d", b[0], b[1], crypto.RandBetween(1, 255))
	from, to := crypto.RandBetween(100, 10000), crypto.RandBetween(100, 10000)
	return fmt.Appendf(nil, "OPTIONS sip:%d@%s SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%s;rport\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:%d@%s>;tag=%s\r\n"+
		"To: <sip:%d@%s>\r\n"+
		"Call-ID: %s@%s\r\n"+
		"CSeq: %d OPTIONS\r\n"+
		"Accept: application/sdp\r\n"+
		"Content-Length: 0\r\n\r\n",
		to, host,
		host, id[:16],
		from, host, id[16:26],
		to, host,
		id[26:], host,
		crypto.RandBetween(1, 1000))
}
