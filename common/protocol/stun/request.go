// Package stun builds STUN messages, RFC 8489.
package stun

import (
	"encoding/base64"
	"encoding/binary"

	"github.com/GFW-knocker/Xray-core/common/crypto"
	"github.com/pion/stun/v3"
)

// RequestSize is the length of what BindingRequest returns.
const RequestSize = 96

const (
	// GOOG-NETWORK-INFO, which browsers add
	attrNetworkInfo = stun.AttrType(0xC057)

	// of a host candidate, RFC 8445 5.1.2: type preference 110, local preference
	// 32542 and component 1
	hostPriority = 110<<24 | 32542<<8 | 255
)

// BindingRequest returns a connectivity check of ICE, RFC 8445, as a browser sends it
// to its peer. The names, keys and IDs are new each time.
func BindingRequest() []byte {
	secret := make([]byte, 32)
	crypto.RandBytesBetween(secret, 0, 255)
	text := base64.RawStdEncoding.EncodeToString(secret[:24]) // 32 characters

	network := make([]byte, 4) // ID and cost
	binary.BigEndian.PutUint16(network, uint16(crypto.RandBetween(1, 10)))
	binary.BigEndian.PutUint16(network[2:], 10)

	m, err := stun.Build(
		stun.TransactionID,
		stun.BindingRequest,
		stun.NewUsername(text[:4]+":"+text[4:8]),
		stun.RawAttribute{Type: attrNetworkInfo, Value: network},
		stun.RawAttribute{Type: stun.AttrICEControlling, Value: secret[24:]},
		stun.RawAttribute{Type: stun.AttrPriority, Value: binary.BigEndian.AppendUint32(nil, hostPriority)},
		stun.NewShortTermIntegrity(text[8:]),
		stun.Fingerprint,
	)
	if err != nil {
		return nil
	}
	return m.Raw
}
