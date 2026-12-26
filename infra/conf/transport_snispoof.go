package conf

import (
	"context"
	"regexp"
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
)

const (
	defaultSpoofDelay = 20 // ms
	maxSpoofDelay     = 2000
)

var spoofNameRegexp = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)+$`)

// SniSpoofConfig is "sniSpoof" of "tlsSettings".
type SniSpoofConfig struct {
	Method string      `json:"method"`
	SNI    StringList  `json:"sni"`
	Strict bool        `json:"strict"`
	Delay  *Int32Range `json:"delay"`
}

func (c *SniSpoofConfig) Build(fingerprint string) (*tls.SniSpoof, error) {
	spoof := &tls.SniSpoof{Method: strings.ToLower(c.Method), Strict: c.Strict}
	switch spoof.Method {
	case "":
		spoof.Method = tls.SpoofGhost
	case tls.SpoofGhost:
	default:
		return nil, errors.New(`unknown "method": `, c.Method)
	}
	for _, name := range c.SNI {
		name = strings.ToLower(strings.TrimSpace(name))
		if len(name) > tls.MaxSpoofName || !spoofNameRegexp.MatchString(name) {
			return nil, errors.New(`invalid "sni": "`, name, `"`)
		}
		spoof.Sni = append(spoof.Sni, name)
	}
	if len(spoof.Sni) == 0 {
		return nil, errors.New(`empty "sni"`)
	}
	// needs uTLS
	if fingerprint == "unsafe" || fingerprint == "hellogolang" {
		return nil, errors.New(`"`, spoof.Method, `" doesn't work with "fingerprint": "`, fingerprint, `"`)
	}
	spoof.DelayMin, spoof.DelayMax = defaultSpoofDelay, defaultSpoofDelay
	if c.Delay != nil {
		if c.Delay.From < 1 || c.Delay.To > maxSpoofDelay {
			return nil, errors.New(`"delay" must be 1 to `, maxSpoofDelay, ` ms: `, c.Delay.String())
		}
		spoof.DelayMin, spoof.DelayMax = uint32(c.Delay.From), uint32(c.Delay.To)
	}
	return spoof, nil
}

// checkSniSpoof refuses what keeps "sniSpoof" from the socket, and warns where
// there is no TCP connection to use it on.
func (c *StreamConfig) checkSniSpoof(protocol string) error {
	switch protocol {
	case "raw", "websocket", "httpupgrade", "grpc", "xhttp":
	default:
		errors.LogWarning(context.Background(), `"sniSpoof" has no effect on the transport `, protocol)
		return nil
	}
	if alpn := c.TLSSettings.ALPN; alpn != nil && len(*alpn) == 1 && (*alpn)[0] == "h3" {
		errors.LogWarning(context.Background(), `"sniSpoof" has no effect over h3`)
		return nil
	}
	if c.FinalMask != nil && len(c.FinalMask.Tcp) > 0 {
		return errors.New(`"sniSpoof" can't be combined with a "tcp" finalmask`)
	}
	if s := c.SocketSettings; s != nil {
		if s.TcpMptcp {
			return errors.New(`"sniSpoof" can't be combined with "tcpMptcp"`)
		}
		if built, err := s.Build(); err == nil && built.Tfo > 0 {
			return errors.New(`"sniSpoof" can't be combined with "tcpFastOpen"`)
		}
	}
	return nil
}
