package conf

import (
	"bytes"
	"encoding/json"

	"github.com/GFW-knocker/Xray-core/common/errors"
	jvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvless/outbound"
	jvmessoutbound "github.com/GFW-knocker/Xray-core/proxy/jvmess/outbound"
	"github.com/GFW-knocker/Xray-core/proxy/mvless"
	mvlessoutbound "github.com/GFW-knocker/Xray-core/proxy/mvless/outbound"
	"github.com/GFW-knocker/Xray-core/proxy/vless"
	vlessoutbound "github.com/GFW-knocker/Xray-core/proxy/vless/outbound"
	vmessoutbound "github.com/GFW-knocker/Xray-core/proxy/vmess/outbound"
	"google.golang.org/protobuf/proto"
)

// GFW-knocker: upstream dropped the nested "vnext" / "servers" outbound settings
// (#7505, #7599) and the outbound "mux" object (#7364). MahsaNG and existing user
// configs are written in both, so the fork keeps reading them.

func isJSONNull(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

// nestedUsers says how many "users" one nested server has to list.
type nestedUsers int

const (
	noNestedUsers       nestedUsers = iota // the credentials are in the server itself
	optionalNestedUsers                    // at most one
	oneNestedUser                          // exactly one
)

// decodeNestedServer reads the nested form of an outbound's settings into flat,
// the flat settings struct that address and port belong to. A flat address
// wins over the nested form, as it always did.
func decodeNestedServer(protocol, field string, raw json.RawMessage, users nestedUsers, flat any, address *Address, port *uint16) error {
	if address.Address != nil {
		return nil
	}
	var servers []json.RawMessage
	if !isJSONNull(raw) {
		if err := json.Unmarshal(raw, &servers); err != nil {
			return errors.New(protocol, ` settings: invalid "`, field, `"`).Base(err)
		}
	}
	if len(servers) != 1 {
		return errors.New(protocol, ` settings: "address" is not set, or "`, field, `" should have one and only one member. Multiple endpoints in "`, field, `" should use multiple `, protocol, ` outbounds and routing balancer instead`)
	}

	var server struct {
		Address Address           `json:"address"`
		Port    uint16            `json:"port"`
		Users   []json.RawMessage `json:"users"`
	}
	if err := json.Unmarshal(servers[0], &server); err != nil {
		return errors.New(protocol, ` settings: invalid "`, field, `"`).Base(err)
	}
	if server.Address.Address == nil {
		return errors.New(protocol, ` `, field, `: "address" is not set`)
	}

	account := servers[0]
	if users != noNestedUsers {
		if len(server.Users) > 1 || users == oneNestedUser && len(server.Users) != 1 {
			return errors.New(protocol, ` `, field, `: "users" should have one and only one member. Multiple members in "users" should use multiple `, protocol, ` outbounds and routing balancer instead`)
		}
		account = nil
		if len(server.Users) == 1 {
			account = server.Users[0]
		}
	}
	if account != nil {
		if err := json.Unmarshal(account, flat); err != nil {
			return errors.New(protocol, ` `, field, `: invalid user`).Base(err)
		}
	}
	// last, so that nothing in the user object can replace them
	*address, *port = server.Address, server.Port
	return nil
}

// legacyMuxReuseTimes is how many connections "mux" put through one connection
// over its lifetime. It could not be configured.
const legacyMuxReuseTimes = 1024

// LegacyMuxConfig is the outbound "mux" object.
type LegacyMuxConfig struct {
	Enabled         bool   `json:"enabled"`
	Concurrency     int16  `json:"concurrency"`
	XudpConcurrency int16  `json:"xudpConcurrency"`
	XudpProxyUDP443 string `json:"xudpProxyUDP443"`
}

// parseLegacyMux returns nil if mux is off, or if settings, the outbound's own,
// have a "multiplex", which wins even when it is empty.
//
// The numbers keep the meaning they had: 0 is 8 for "concurrency" and "share the
// TCP pool" for "xudpConcurrency", and a negative one turns that pool off. The
// negative ones are passed on as they are, see multiplex.Client.Dispatch.
func parseLegacyMux(raw json.RawMessage, settings []byte) (*LegacyMuxConfig, error) {
	if isJSONNull(raw) {
		return nil, nil
	}
	var native struct {
		Multiplex json.RawMessage `json:"multiplex"`
	}
	if err := json.Unmarshal(settings, &native); err == nil && !isJSONNull(native.Multiplex) {
		return nil, nil
	}
	m := new(LegacyMuxConfig)
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, errors.New("failed to build Mux config").Base(err)
	}
	switch m.XudpProxyUDP443 {
	case "":
		m.XudpProxyUDP443 = "reject"
	case "reject", "allow", "skip":
	default:
		return nil, errors.New(`unknown "xudpProxyUDP443": `, m.XudpProxyUDP443)
	}
	if !m.Enabled {
		return nil, nil
	}
	if m.Concurrency == 0 {
		m.Concurrency = 8
	}
	return m, nil
}

// apply moves the settings into the outbound that now owns them. It reports
// false for protocols that can no longer multiplex.
func (m *LegacyMuxConfig) apply(settings proto.Message) bool {
	forVLESS := func() *vless.Multiplex {
		return &vless.Multiplex{
			MaxInnerConns:     int32(m.Concurrency),
			XudpMaxInnerConns: int32(m.XudpConcurrency),
			XudpProxyUDP443:   m.XudpProxyUDP443,
			MaxReuseTimes:     legacyMuxReuseTimes,
			XudpMaxReuseTimes: legacyMuxReuseTimes,
		}
	}
	switch c := settings.(type) {
	case *vlessoutbound.Config:
		c.Multiplex = forVLESS()
	case *jvlessoutbound.Config:
		c.Multiplex = forVLESS()
	case *vmessoutbound.Config:
		c.Multiplex = forVLESS()
	case *jvmessoutbound.Config:
		c.Multiplex = forVLESS()
	case *mvlessoutbound.Config:
		c.Multiplex = &mvless.Multiplex{
			MaxInnerConns:     int32(m.Concurrency),
			XudpMaxInnerConns: int32(m.XudpConcurrency),
			XudpProxyUDP443:   m.XudpProxyUDP443,
			MaxReuseTimes:     legacyMuxReuseTimes,
			XudpMaxReuseTimes: legacyMuxReuseTimes,
		}
	default:
		return false
	}
	return true
}
