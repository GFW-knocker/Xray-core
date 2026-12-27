package conf

import (
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

const (
	// seconds
	defaultResetKeepAlive = 5
	maxResetKeepAlive     = 3600
)

// TCPResetConfig is "tcpReset" of "sockopt".
type TCPResetConfig struct {
	Method    string    `json:"method"`
	TTL       *SpoofTTL `json:"ttl"`
	Strict    bool      `json:"strict"`
	KeepAlive *uint32   `json:"keepAlive"`
}

func (c *SocketConfig) buildTCPReset(tfo int32) (*internet.TcpReset, error) {
	if c.TCPReset == nil {
		return nil, nil
	}
	reset := &internet.TcpReset{
		Method:    strings.ToLower(c.TCPReset.Method),
		Strict:    c.TCPReset.Strict,
		KeepAlive: defaultResetKeepAlive,
	}
	switch reset.Method {
	case "":
		reset.Method = internet.ResetTTL
	case internet.ResetTTL:
	case internet.ResetSeq:
		if c.TCPReset.TTL != nil {
			return nil, errors.New(`"ttl" is for the method "`, internet.ResetTTL, `"`)
		}
	default:
		return nil, errors.New(`unknown "method": `, c.TCPReset.Method)
	}
	if c.TCPReset.TTL != nil {
		reset.Ttl = uint32(*c.TCPReset.TTL)
	}
	if c.TCPReset.KeepAlive != nil {
		if *c.TCPReset.KeepAlive < 1 || *c.TCPReset.KeepAlive > maxResetKeepAlive {
			return nil, errors.New(`"keepAlive" must be 1 to `, maxResetKeepAlive, ` seconds: `, *c.TCPReset.KeepAlive)
		}
		reset.KeepAlive = *c.TCPReset.KeepAlive
	}
	for name, set := range map[string]bool{
		"dialerProxy": c.DialerProxy != "",
		"tcpFastOpen": tfo > 0,
		"tcpMptcp":    c.TcpMptcp,
		"tcpMaxSeg":   c.TCPMaxSeg != 0,
	} {
		if set {
			return nil, errors.New(`can't be combined with "`, name, `"`)
		}
	}
	return reset, nil
}
