package conf

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/common/serial"
	"github.com/GFW-knocker/Xray-core/common/task"
	"github.com/GFW-knocker/Xray-core/common/uuid"
	"github.com/GFW-knocker/Xray-core/proxy/mvless"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/inbound"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/multiplex"
	"github.com/GFW-knocker/Xray-core/proxy/mvless/outbound"
	"google.golang.org/protobuf/proto"
)

type MVLessInboundFallback struct {
	Name string          `json:"name"`
	Alpn string          `json:"alpn"`
	Path string          `json:"path"`
	Type string          `json:"type"`
	Dest json.RawMessage `json:"dest"`
	Xver uint64          `json:"xver"`
}

type MVLessInboundConfig struct {
	Users      []json.RawMessage        `json:"users"`
	Clients    []json.RawMessage        `json:"clients"`
	Decryption string                   `json:"decryption"`
	Fallbacks  []*MVLessInboundFallback `json:"fallbacks"`
	Flow       string                   `json:"flow"`
	Testseed   []uint32                 `json:"testseed"`
}

// Build implements Buildable
func (c *MVLessInboundConfig) Build() (proto.Message, error) {
	config := new(inbound.Config)

	if c.Clients != nil {
		c.Users = c.Clients
	}
	config.Users = make([]*protocol.User, len(c.Users))
	switch c.Flow {
	case mvless.XRV, "":
	default:
		return nil, errors.New(`MVLESS "settings.flow" doesn't support "` + c.Flow + `" in this version`)
	}
	processClient := func(idx int) error {
		rawUser := c.Users[idx]
		user := new(protocol.User)
		if err := json.Unmarshal(rawUser, user); err != nil {
			return errors.New(`MVLESS users: invalid user`).Base(err)
		}
		account := new(mvless.Account)
		if err := json.Unmarshal(rawUser, account); err != nil {
			return errors.New(`MVLESS users: invalid user`).Base(err)
		}

		u, err := uuid.ParseString(account.Id)
		if err != nil {
			return err
		}
		account.Id = u.String()

		switch account.Flow {
		case "":
			account.Flow = c.Flow
		case mvless.XRV:
		default:
			return errors.New(`MVLESS users: "flow" doesn't support "` + account.Flow + `" in this version`)
		}

		if len(account.Testseed) < 4 {
			account.Testseed = c.Testseed
		}

		if account.Encryption != "" {
			return errors.New(`MVLESS users: "encryption" should not be in inbound settings`)
		}

		if account.Reverse != nil {
			if account.Reverse.Tag == "" {
				return errors.New(`MVLESS users: "tag" can't be empty for "reverse"`)
			}
			if account.Reverse.Sniffing != nil { // may not be reached: error json unmarshal
				return errors.New(`MVLESS users: inbound's "reverse" can't have "sniffing"`)
			}
		}

		user.Account = serial.ToTypedMessage(account)
		config.Users[idx] = user
		return nil
	}

	if err := task.ParallelForN(len(c.Users), processClient); err != nil {
		return nil, err
	}

	dec, err := parseMVLESSEncryption(c.Decryption, false)
	if err != nil {
		return nil, err
	}
	config.Decryption = dec.key
	config.Padding = dec.padding
	config.XorMode = dec.xorMode
	config.SecondsFrom = dec.secondsFrom
	config.SecondsTo = dec.secondsTo

	if config.Decryption != "none" && c.Fallbacks != nil {
		return nil, errors.New(`MVLESS settings: "fallbacks" can not be used together with "decryption"`)
	}

	for _, fb := range c.Fallbacks {
		var i uint16
		var s string
		if err := json.Unmarshal(fb.Dest, &i); err == nil {
			s = strconv.Itoa(int(i))
		} else {
			_ = json.Unmarshal(fb.Dest, &s)
		}
		config.Fallbacks = append(config.Fallbacks, &inbound.Fallback{
			Name: fb.Name,
			Alpn: fb.Alpn,
			Path: fb.Path,
			Type: fb.Type,
			Dest: s,
			Xver: fb.Xver,
		})
	}
	for _, fb := range config.Fallbacks {
		/*
			if fb.Alpn == "h2" && fb.Path != "" {
				return nil, errors.New(`MVLESS fallbacks: "alpn":"h2" doesn't support "path"`)
			}
		*/
		if fb.Path != "" && fb.Path[0] != '/' {
			return nil, errors.New(`MVLESS fallbacks: "path" must be empty or start with "/"`)
		}
		if fb.Type == "" && fb.Dest != "" {
			if fb.Dest == "serve-ws-none" {
				fb.Type = "serve"
			} else if filepath.IsAbs(fb.Dest) || fb.Dest[0] == '@' {
				fb.Type = "unix"
				if strings.HasPrefix(fb.Dest, "@@") && (runtime.GOOS == "linux" || runtime.GOOS == "android") {
					fullAddr := make([]byte, len(syscall.RawSockaddrUnix{}.Path)) // may need padding to work with haproxy
					copy(fullAddr, fb.Dest[1:])
					fb.Dest = string(fullAddr)
				}
			} else {
				if _, err := strconv.Atoi(fb.Dest); err == nil {
					fb.Dest = "localhost:" + fb.Dest
				}
				if _, _, err := net.SplitHostPort(fb.Dest); err == nil {
					fb.Type = "tcp"
				}
			}
		}
		if fb.Type == "" {
			return nil, errors.New(`MVLESS fallbacks: please fill in a valid value for every "dest"`)
		}
		if fb.Xver > 2 {
			return nil, errors.New(`MVLESS fallbacks: invalid PROXY protocol version, "xver" only accepts 0, 1, 2`)
		}
	}

	return config, nil
}

type MVLessReverseConfig struct {
	Tag      string          `json:"tag"`
	Sniffing *SniffingConfig `json:"sniffing"`
}

func (c *MVLessReverseConfig) Build() (*mvless.Reverse, error) {
	if c.Tag == "" {
		return nil, errors.New(`MVLESS reverse: "tag" can't be empty`)
	}
	r := &mvless.Reverse{
		Tag: c.Tag,
	}
	if c.Sniffing != nil {
		sc, err := c.Sniffing.Build()
		if err != nil {
			return nil, errors.New(`MVLESS reverse: invalid "sniffing" config`).Base(err)
		}
		r.Sniffing = sc
	}
	return r, nil
}

type MVLessMultiplexConfig struct {
	Concurrency     int16  `json:"concurrency"`
	XudpConcurrency int16  `json:"xudpConcurrency"`
	XudpProxyUDP443 string `json:"xudpProxyUDP443"`
}

func (c *MVLessMultiplexConfig) Build() (*mvless.Multiplex, error) {
	if c == nil {
		return nil, nil
	}
	if c.Concurrency < 0 || c.XudpConcurrency < 0 {
		return nil, errors.New(`multiplex "concurrency" and "xudpConcurrency" must be non-negative`)
	}
	udp443 := c.XudpProxyUDP443
	if udp443 == "" {
		udp443 = "reject"
	}
	return multiplex.NormalizeConfig(&mvless.Multiplex{
		Concurrency: int32(c.Concurrency), XudpConcurrency: int32(c.XudpConcurrency), XudpProxyUDP443: udp443,
	})
}

type MVLessOutboundConfig struct {
	Address    Address                `json:"address"`
	Port       uint16                 `json:"port"`
	Level      uint32                 `json:"level"`
	Email      string                 `json:"email"`
	Id         string                 `json:"id"`
	Flow       string                 `json:"flow"`
	Seed       string                 `json:"seed"`
	Encryption string                 `json:"encryption"`
	Multiplex  *MVLessMultiplexConfig `json:"multiplex"`
	Reverse    *MVLessReverseConfig   `json:"reverse"`
	Testpre    uint32                 `json:"testpre"`
	Testseed   []uint32               `json:"testseed"`

	LegacyVnext json.RawMessage `json:"vnext"` // GFW-knocker: nested format, see legacy_outbound.go
}

// Build implements Buildable
func (c *MVLessOutboundConfig) Build() (proto.Message, error) {
	if err := decodeNestedServer("MVLESS", "vnext", c.LegacyVnext, oneNestedUser, c, &c.Address, &c.Port); err != nil {
		return nil, err
	}
	multiplex, err := c.Multiplex.Build()
	if err != nil {
		return nil, err
	}
	config := &outbound.Config{Multiplex: multiplex}

	uid, err := uuid.ParseString(c.Id)
	if err != nil {
		return nil, err
	}

	switch c.Flow {
	case "":
	case mvless.XRV, mvless.XRV + "-udp443":
	default:
		return nil, errors.New(`MVLESS users: "flow" doesn't support "` + c.Flow + `" in this version`)
	}

	spec := &protocol.ServerEndpoint{
		Address: c.Address.Build(),
		Port:    uint32(c.Port),
	}
	user := &protocol.User{
		Level: c.Level,
		Email: c.Email,
	}
	account := &mvless.Account{
		Id:   uid.String(),
		Flow: c.Flow,
		// Seed: c.Seed,
		Encryption: c.Encryption,
		Testpre:    c.Testpre,
		Testseed:   c.Testseed,
	}
	if c.Reverse != nil {
		rvs, err := c.Reverse.Build()
		if err != nil {
			return nil, err
		}
		account.Reverse = rvs
	}

	enc, err := parseMVLESSEncryption(account.Encryption, true)
	if err != nil {
		return nil, err
	}
	account.Encryption = enc.key
	account.Padding = enc.padding
	account.XorMode = enc.xorMode
	account.Seconds = enc.seconds

	user.Account = serial.ToTypedMessage(account)
	spec.User = user

	config.Vnext = spec
	return config, nil
}

type parsedMVLESSEncryption struct {
	key         string
	padding     string
	xorMode     uint32
	seconds     uint32
	secondsFrom int64
	secondsTo   int64
}

func parseMVLESSEncryption(raw string, isOutbound bool) (parsedMVLESSEncryption, error) {
	field, scope := "decryption", "settings"
	if isOutbound {
		field, scope = "encryption", "users"
	}
	if raw == "" {
		return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: please add/set "`, field, `":"none"`)
	}
	if raw == "none" {
		return parsedMVLESSEncryption{key: "none"}, nil
	}
	s := strings.Split(raw, ".")
	if len(s) < 4 || s[0] != "mlkem768x25519plus" {
		return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: unsupported "`, field, `": `, raw)
	}
	var out parsedMVLESSEncryption
	switch s[1] {
	case "native":
	case "xorpub":
		out.xorMode = 1
	case "random":
		out.xorMode = 2
	default:
		return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: unsupported "`, field, `" mode: `, s[1])
	}
	if isOutbound {
		switch s[2] {
		case "1rtt":
		case "0rtt":
			out.seconds = 1
		default:
			return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: unsupported "`, field, `" rtt: `, s[2])
		}
	} else {
		t := strings.SplitN(strings.TrimSuffix(s[2], "s"), "-", 2)
		i, err := strconv.Atoi(t[0])
		if err != nil {
			return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: invalid "`, field, `" seconds: `, s[2]).Base(err)
		}
		out.secondsFrom = int64(i)
		if len(t) == 2 {
			i, err := strconv.Atoi(t[1])
			if err != nil {
				return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: invalid "`, field, `" seconds: `, s[2]).Base(err)
			}
			out.secondsTo = int64(i)
		}
	}
	altKeyLen := 64
	if isOutbound {
		altKeyLen = 1184
	}
	padding := 0
	for i, r := range s[3:] {
		if len(r) < 20 {
			padding += len(r) + 1
			continue
		}
		for _, r := range s[3+i:] {
			b, err := base64.RawURLEncoding.DecodeString(r)
			if err != nil || (len(b) != 32 && len(b) != altKeyLen) {
				return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: invalid "`, field, `" key segment`)
			}
		}
		rest := raw[27+len(s[2]):]
		if padding > 0 {
			out.padding = rest[:padding-1]
			rest = rest[padding:]
		}
		out.key = rest
		return out, nil
	}
	return parsedMVLESSEncryption{}, errors.New(`MVLESS `, scope, `: missing "`, field, `" key segment`)
}
