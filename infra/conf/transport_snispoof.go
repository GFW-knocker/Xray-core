package conf

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/transport/internet/tls"
)

const (
	// ms
	defaultGhostDelay = 20
	defaultDecoyDelay = 30
	maxSpoofDelay     = 2000

	defaultDecoyMargin = 2
	maxDecoyMargin     = 20
)

var spoofNameRegexp = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)+$`)

// SniSpoofConfig is "sniSpoof" of "tlsSettings".
type SniSpoofConfig struct {
	Method string      `json:"method"`
	SNI    StringList  `json:"sni"`
	Strict bool        `json:"strict"`
	Delay  *Int32Range `json:"delay"`

	// decoy only
	TTL         *SpoofTTL `json:"ttl"`
	Margin      *uint32   `json:"margin"`
	Fingerprint string    `json:"fingerprint"`
}

// SpoofTTL is a number, or 0 for "auto".
type SpoofTTL uint32

func (t *SpoofTTL) UnmarshalJSON(data []byte) error {
	text := strings.Trim(string(data), `"`)
	if strings.EqualFold(text, "auto") {
		*t = 0
		return nil
	}
	ttl, err := strconv.ParseUint(text, 10, 8)
	if err != nil || ttl == 0 {
		return errors.New(`"ttl" must be "auto" or 1 to 255: `, text)
	}
	*t = SpoofTTL(ttl)
	return nil
}

func (c *SniSpoofConfig) Build(fingerprint string) (*tls.SniSpoof, error) {
	spoof := &tls.SniSpoof{Method: strings.ToLower(c.Method), Strict: c.Strict}
	switch spoof.Method {
	case "":
		spoof.Method = tls.SpoofGhost
	case tls.SpoofGhost, tls.SpoofDecoy:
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
	delay := uint32(defaultGhostDelay)
	if spoof.Method == tls.SpoofDecoy {
		delay = defaultDecoyDelay
		if err := c.buildDecoy(spoof); err != nil {
			return nil, err
		}
	} else if c.TTL != nil || c.Margin != nil || c.Fingerprint != "" {
		return nil, errors.New(`"ttl", "margin" and "fingerprint" are for the method "`, tls.SpoofDecoy, `", not "`, spoof.Method, `"`)
	}
	spoof.DelayMin, spoof.DelayMax = delay, delay
	if c.Delay != nil {
		if c.Delay.From < 1 || c.Delay.To > maxSpoofDelay {
			return nil, errors.New(`"delay" must be 1 to `, maxSpoofDelay, ` ms: `, c.Delay.String())
		}
		spoof.DelayMin, spoof.DelayMax = uint32(c.Delay.From), uint32(c.Delay.To)
	}
	return spoof, nil
}

func (c *SniSpoofConfig) buildDecoy(spoof *tls.SniSpoof) error {
	if c.TTL != nil {
		spoof.Ttl = uint32(*c.TTL)
	}
	spoof.Margin = defaultDecoyMargin
	if c.Margin != nil {
		if spoof.Ttl != 0 {
			return errors.New(`"margin" only works with "ttl": "auto"`)
		}
		if *c.Margin < 1 || *c.Margin > maxDecoyMargin {
			return errors.New(`"margin" must be 1 to `, maxDecoyMargin, `: `, *c.Margin)
		}
		spoof.Margin = *c.Margin
	}
	spoof.Fingerprint = strings.ToLower(c.Fingerprint)
	if spoof.Fingerprint == "unsafe" || spoof.Fingerprint == "hellogolang" || tls.GetFingerprint(spoof.Fingerprint) == nil {
		return errors.New(`invalid "fingerprint": `, c.Fingerprint)
	}
	return nil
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
