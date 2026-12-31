package conf

import (
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/common/task"
	"github.com/GFW-knocker/Xray-core/proxy/masque"
	"google.golang.org/protobuf/proto"
)

// MasqueUserConfig is a client of the MASQUE inbound.
type MasqueUserConfig struct {
	// PublicKey belongs to the "privateKey" of the client's outbound.
	PublicKey string `json:"publicKey"`
	Level     uint32 `json:"level"`
	Email     string `json:"email"`
}

// MasqueServerConfig is the MASQUE inbound. MasqueConfig is the outbound.
type MasqueServerConfig struct {
	// PrivateKey is what clients pin in "pinnedPeerPublicKeySha256". It is not
	// needed when "tlsSettings" has certificates.
	PrivateKey string `json:"privateKey"`
	// Transport is "h3", "h2", or both when it is left out.
	Transport string `json:"transport"`
	// Address is what every client is given.
	Address []string            `json:"address"`
	MTU     int32               `json:"mtu"`
	Users   []*MasqueUserConfig `json:"users"`
	Clients []*MasqueUserConfig `json:"clients"`
}

// Build implements Buildable.
func (c *MasqueServerConfig) Build() (proto.Message, error) {
	config := &masque.ServerConfig{
		PrivateKey: c.PrivateKey,
		Address:    c.Address,
		Mtu:        c.MTU,
	}

	if c.PrivateKey != "" {
		if _, err := masque.ParsePrivateKey(c.PrivateKey); err != nil {
			return nil, errors.New(`invalid MASQUE "privateKey"`).Base(err)
		}
	}

	switch strings.ToLower(c.Transport) {
	case "", "both":
		config.H3, config.H2 = true, true
	case "h3":
		config.H3 = true
	case "h2":
		config.H2 = true
	default:
		return nil, errors.New(`unsupported MASQUE "transport": `, c.Transport, ` (want "h3", "h2" or "both")`)
	}

	if _, err := masque.ParseAssignedAddresses(c.Address); err != nil {
		return nil, err
	}
	// 1280 is the least that IPv6 runs on.
	if c.MTU != 0 && (c.MTU < 1280 || c.MTU > 65535) {
		return nil, errors.New(`MASQUE "mtu" of an inbound is out of range: `, c.MTU)
	}

	if c.Clients != nil {
		c.Users = c.Clients
	}
	config.Users = make([]*protocol.User, len(c.Users))
	if err := task.ParallelForN(len(c.Users), func(i int) error {
		user := c.Users[i]
		if _, err := masque.ParsePublicKey(user.PublicKey); err != nil {
			return errors.New(`invalid MASQUE "publicKey" of `, user.Email).Base(err)
		}
		config.Users[i] = &protocol.User{
			Email:   user.Email,
			Level:   user.Level,
			Account: serial.ToTypedMessage(&masque.Account{PublicKey: user.PublicKey}),
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return config, nil
}
