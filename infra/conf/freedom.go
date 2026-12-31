package conf

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"strconv"
	"strings"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/geodata"
	"github.com/GFW-knocker/Xray-core/common/log"
	xnet "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/protocol"
	"github.com/GFW-knocker/Xray-core/proxy/freedom"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

type FreedomConfig struct {
	TargetStrategy string                   `json:"targetStrategy"`
	DomainStrategy string                   `json:"domainStrategy"`
	Redirect       string                   `json:"redirect"`
	UserLevel      uint32                   `json:"userLevel"`
	Fragment       *Fragment                `json:"fragment"`
	Noise          *Noise                   `json:"noise"`
	Noises         []*Noise                 `json:"noises"`
	NoiseKeepAlive uint32                   `json:"noiseKeepAlive"`
	ProxyProtocol  uint32                   `json:"proxyProtocol"`
	IPsBlocked     *StringList              `json:"ipsBlocked"`
	Firewall       []*FreedomFirewallConfig `json:"firewall"`
	FinalRules     []*FreedomFirewallConfig `json:"finalRules"`
}

// Upper bounds for the "fragment" ranges. These exist because the values are
// parsed as uint64 but used as int64 in proxy/freedom: a value above 2^63 wraps
// negative there, which panics on the slice bounds (length, packets) or
// silently skips the delay (interval).
const (
	// A TLS record's length field is two bytes, so a fragment can never
	// usefully be longer -- and a batch can never hold more records than a
	// maximum-size record can be split into.
	maxFragmentLength  = 65535
	maxFragmentBatch   = 65535
	maxFragmentPackets = 65535
	// Milliseconds. An hour is far past any real use and keeps the
	// time.Duration multiplication in proxy/freedom in range.
	maxFragmentInterval         = 3600000
	minFragmentLength           = -254
	defaultEmptyRecordLengthMax = 20
)

func parseFragmentLength(s string) (int64, int64, error) {
	if s == "" {
		return 0, 0, errors.New("Length can't be empty")
	}
	negative := strings.HasPrefix(s, "-")
	parts := strings.Split(strings.TrimPrefix(s, "-"), "-")
	if len(parts) > 2 {
		return 0, 0, errors.New("Invalid Length: ", s)
	}

	a, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, 0, errors.New("Invalid LengthMin").Base(err)
	}
	if negative && a > -minFragmentLength {
		return 0, 0, errors.New("LengthMin can't be less than ", minFragmentLength)
	}
	if a > maxFragmentLength {
		return 0, 0, errors.New("Length can't be greater than ", maxFragmentLength)
	}
	lengthMin := int64(a)
	if negative {
		lengthMin = -lengthMin
	}

	var lengthMax int64
	if len(parts) == 2 {
		b, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			return 0, 0, errors.New("Invalid LengthMax").Base(err)
		}
		if b > maxFragmentLength {
			return 0, 0, errors.New("LengthMax can't be greater than ", maxFragmentLength)
		}
		lengthMax = int64(b)
	} else if lengthMin <= 0 {
		lengthMax = defaultEmptyRecordLengthMax
	} else {
		lengthMax = lengthMin
	}

	if lengthMin > lengthMax {
		lengthMin, lengthMax = lengthMax, lengthMin
	}
	if lengthMax <= 0 {
		return 0, 0, errors.New("LengthMax must be greater than 0 when LengthMin is 0 or negative")
	}
	return lengthMin, lengthMax, nil
}

type Fragment struct {
	Packets      string      `json:"packets"`
	Length       string      `json:"length"`
	Interval     string      `json:"interval"`
	Batch        string      `json:"batch"`
	Host1_header string      `json:"host1_header"`
	Host1_domain string      `json:"host1_domain"`
	Host2_header string      `json:"host2_header"`
	Host2_domain string      `json:"host2_domain"`
	MaxSplit     *Int32Range `json:"maxSplit"`
	FirstRequest string      `json:"firstRequest"`
}

// defaultFirstRequest is the path requested when "firstRequest" is absent.
const defaultFirstRequest = "/cdn-cgi/trace"

// buildFakeHost2 is for "packets": "fakehost2", which needs "host1_domain" and
// has "firstRequest" as its only other option. The rest is ignored, so that a
// config for "fakehost" works with it too.
func (f *Fragment) buildFakeHost2() (*freedom.Fragment, error) {
	valid := func(s string) bool {
		return strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) < 0
	}
	if f.Host1_domain == "" {
		return nil, errors.New(`"packets": "fakehost2" needs "host1_domain"`)
	}
	if !valid(f.Host1_domain) || strings.ContainsAny(f.Host1_domain, "/@?#") {
		return nil, errors.New("invalid host1_domain: ", f.Host1_domain)
	}
	first := f.FirstRequest
	switch {
	case first == "":
		first = defaultFirstRequest
	case strings.EqualFold(first, "none"):
		first = ""
	case !strings.HasPrefix(first, "/") || !valid(first):
		return nil, errors.New(`"firstRequest" must be a path or "none": `, first)
	}
	return &freedom.Fragment{
		FakeHost2:    true,
		Host1Domain:  f.Host1_domain,
		FirstRequest: first,
	}, nil
}

type Noise struct {
	Type    string      `json:"type"`
	Packet  string      `json:"packet"`
	Delay   *Int32Range `json:"delay"`
	Count   *Int32Range `json:"count"`
	ApplyTo string      `json:"applyTo"`
}

type FreedomFirewallConfig struct {
	Action     string              `json:"action"`
	Network    *NetworkList        `json:"network"`
	Port       *PortList           `json:"port"`
	IP         *StringList         `json:"ip"`
	Delay      *Int32Range         `json:"delay"`
	LogLevel   string              `json:"logLevel"`
	Reply      *FreedomReplyConfig `json:"reply"`
	BlockDelay *Int32Range         `json:"blockDelay"`
}

type FreedomReplyConfig struct {
	Type               string `json:"type"`
	CustomResponseData string `json:"customResponseData"`
}

func (c *FreedomReplyConfig) Build() (*freedom.Reply, error) {
	replyType := strings.ToLower(c.Type)
	switch replyType {
	case "none", "":
		return &freedom.Reply{Type: "none"}, nil
	case "http":
		return &freedom.Reply{Type: "http"}, nil
	case "custom":
		data, err := base64.StdEncoding.DecodeString(c.CustomResponseData)
		if err != nil {
			return nil, errors.New("failed to decode custom reply data: " + err.Error())
		}
		return &freedom.Reply{Type: "custom", CustomResponseData: data}, nil
	default:
		return nil, errors.New("unknown firewall reply: " + replyType)
	}
}

// Build implements Buildable
func (c *FreedomConfig) Build() (proto.Message, error) {
	if c.IPsBlocked != nil {
		// todo: remove legacy
		errors.LogWarning(context.Background(), `The feature "ipsBlocked" has been removed and migrated to "firewall". Please update your config(s) according to release note and documentation.`)
	}

	config := new(freedom.Config)
	targetStrategy := c.TargetStrategy
	if targetStrategy == "" {
		targetStrategy = c.DomainStrategy
	}
	switch strings.ToLower(targetStrategy) {
	case "asis", "":
		config.DomainStrategy = internet.DomainStrategy_AS_IS
	case "useip":
		config.DomainStrategy = internet.DomainStrategy_USE_IP
	case "useipv4":
		config.DomainStrategy = internet.DomainStrategy_USE_IP4
	case "useipv6":
		config.DomainStrategy = internet.DomainStrategy_USE_IP6
	case "useipv4v6":
		config.DomainStrategy = internet.DomainStrategy_USE_IP46
	case "useipv6v4":
		config.DomainStrategy = internet.DomainStrategy_USE_IP64
	case "forceip":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP
	case "forceipv4":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP4
	case "forceipv6":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP6
	case "forceipv4v6":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP46
	case "forceipv6v4":
		config.DomainStrategy = internet.DomainStrategy_FORCE_IP64
	default:
		return nil, errors.New("unsupported domain strategy: ", targetStrategy)
	}

	if c.Fragment != nil && strings.EqualFold(c.Fragment.Packets, "fakehost2") {
		fragment, err := c.Fragment.buildFakeHost2()
		if err != nil {
			return nil, err
		}
		config.Fragment = fragment
	} else if c.Fragment != nil {
		config.Fragment = new(freedom.Fragment)
		var err, err2 error

		config.Fragment.FakeHost = false

		switch strings.ToLower(c.Fragment.Packets) {
		case "tlshello":
			// TLS Hello Fragmentation (into multiple handshake messages)
			config.Fragment.PacketsFrom = 0
			config.Fragment.PacketsTo = 1
		case "fakehost":
			// fake host header with no fragmentation
			config.Fragment.PacketsFrom = 1
			config.Fragment.PacketsTo = 1
			config.Fragment.FakeHost = true
		case "":
			// TCP Segmentation (all packets)
			config.Fragment.PacketsFrom = 0
			config.Fragment.PacketsTo = 0
		default:
			// TCP Segmentation (range)
			packetsFromTo := strings.Split(c.Fragment.Packets, "-")
			if len(packetsFromTo) == 2 {
				config.Fragment.PacketsFrom, err = strconv.ParseUint(packetsFromTo[0], 10, 64)
				config.Fragment.PacketsTo, err2 = strconv.ParseUint(packetsFromTo[1], 10, 64)
			} else {
				config.Fragment.PacketsFrom, err = strconv.ParseUint(packetsFromTo[0], 10, 64)
				config.Fragment.PacketsTo = config.Fragment.PacketsFrom
			}
			if err != nil {
				return nil, errors.New("Invalid PacketsFrom").Base(err)
			}
			if err2 != nil {
				return nil, errors.New("Invalid PacketsTo").Base(err2)
			}
			if config.Fragment.PacketsFrom > config.Fragment.PacketsTo {
				config.Fragment.PacketsFrom, config.Fragment.PacketsTo = config.Fragment.PacketsTo, config.Fragment.PacketsFrom
			}
			if config.Fragment.PacketsFrom == 0 {
				return nil, errors.New("PacketsFrom can't be 0")
			}
			if config.Fragment.PacketsTo > maxFragmentPackets {
				return nil, errors.New("PacketsTo can't be greater than ", maxFragmentPackets)
			}
		}

		{
			lengthMin, lengthMax, err := parseFragmentLength(c.Fragment.Length)
			if err != nil {
				return nil, err
			}
			if lengthMin <= 0 {
				if config.Fragment.PacketsFrom == 0 && config.Fragment.PacketsTo == 1 {
					config.Fragment.EmptyRecordMinor = uint32(1 - lengthMin)
				}
				lengthMin = 1
			}
			config.Fragment.LengthMin = uint64(lengthMin)
			config.Fragment.LengthMax = uint64(lengthMax)
		}

		{
			if c.Fragment.Interval == "" {
				return nil, errors.New("Interval can't be empty")
			}
			intervalMinMax := strings.Split(c.Fragment.Interval, "-")
			if len(intervalMinMax) == 2 {
				config.Fragment.IntervalMin, err = strconv.ParseUint(intervalMinMax[0], 10, 64)
				config.Fragment.IntervalMax, err2 = strconv.ParseUint(intervalMinMax[1], 10, 64)
			} else {
				config.Fragment.IntervalMin, err = strconv.ParseUint(intervalMinMax[0], 10, 64)
				config.Fragment.IntervalMax = config.Fragment.IntervalMin
			}
			if err != nil {
				return nil, errors.New("Invalid IntervalMin").Base(err)
			}
			if err2 != nil {
				return nil, errors.New("Invalid IntervalMax").Base(err2)
			}
			if config.Fragment.IntervalMin > config.Fragment.IntervalMax {
				config.Fragment.IntervalMin, config.Fragment.IntervalMax = config.Fragment.IntervalMax, config.Fragment.IntervalMin
			}
			if config.Fragment.IntervalMax > maxFragmentInterval {
				return nil, errors.New("IntervalMax can't be greater than ", maxFragmentInterval, " ms")
			}
		}

		{
			// How many TLS records are batched into one write before sleeping
			// for "interval". Absent means 10-20, which is what was hardcoded
			// before this became configurable.
			if c.Fragment.Batch == "" {
				config.Fragment.BatchMin = 10
				config.Fragment.BatchMax = 20
			} else {
				batchMinMax := strings.Split(c.Fragment.Batch, "-")
				if len(batchMinMax) == 2 {
					config.Fragment.BatchMin, err = strconv.ParseUint(batchMinMax[0], 10, 64)
					config.Fragment.BatchMax, err2 = strconv.ParseUint(batchMinMax[1], 10, 64)
				} else {
					config.Fragment.BatchMin, err = strconv.ParseUint(batchMinMax[0], 10, 64)
					config.Fragment.BatchMax = config.Fragment.BatchMin
				}
				if err != nil {
					return nil, errors.New("Invalid BatchMin").Base(err)
				}
				if err2 != nil {
					return nil, errors.New("Invalid BatchMax").Base(err2)
				}
				if config.Fragment.BatchMin > config.Fragment.BatchMax {
					config.Fragment.BatchMin, config.Fragment.BatchMax = config.Fragment.BatchMax, config.Fragment.BatchMin
				}
				if config.Fragment.BatchMax > maxFragmentBatch {
					return nil, errors.New("BatchMax can't be greater than ", maxFragmentBatch)
				}
			}
		}

		{
			if c.Fragment.Host1_header == "" {
				config.Fragment.Host1Header = "Host : "
			} else {
				config.Fragment.Host1Header = c.Fragment.Host1_header
			}

			if c.Fragment.Host1_domain == "" {
				config.Fragment.Host1Domain = "cloudflare.com"
			} else {
				config.Fragment.Host1Domain = c.Fragment.Host1_domain
			}

			if c.Fragment.Host2_header == "" {
				config.Fragment.Host2Header = "Host:   "
			} else {
				config.Fragment.Host2Header = c.Fragment.Host2_header
			}

			if c.Fragment.Host2_domain == "" {
				config.Fragment.Host2Domain = "cloudflare.com"
			} else {
				config.Fragment.Host2Domain = c.Fragment.Host2_domain
			}

			if c.Fragment.MaxSplit != nil {
				config.Fragment.MaxSplitMin = uint64(c.Fragment.MaxSplit.From)
				config.Fragment.MaxSplitMax = uint64(c.Fragment.MaxSplit.To)
			}

		}

	}

	if c.Noise != nil {
		return nil, errors.PrintRemovedFeatureError("noise = { ... }", "noises = [ { ... } ]")
	}

	if c.Noises != nil {
		for _, n := range c.Noises {
			NConfig, err := ParseNoise(n)
			if err != nil {
				return nil, err
			}
			config.Noises = append(config.Noises, NConfig)
		}
	}

	// nosekeepalive keep repeating noise every n sec
	// if not defined in json, default is zero which is disable
	config.NoiseKeepAlive = c.NoiseKeepAlive

	config.UserLevel = c.UserLevel

	if len(c.Redirect) > 0 {
		host, portStr, err := net.SplitHostPort(c.Redirect)
		if err != nil {
			return nil, errors.New("invalid redirect address: ", c.Redirect, ": ", err).Base(err)
		}
		port, err := xnet.PortFromString(portStr)
		if err != nil {
			return nil, errors.New("invalid redirect port: ", c.Redirect, ": ", err).Base(err)
		}
		config.DestinationOverride = &freedom.DestinationOverride{
			Server: &protocol.ServerEndpoint{
				Port: uint32(port),
			},
		}

		if len(host) > 0 {
			config.DestinationOverride.Server.Address = xnet.NewIPOrDomain(xnet.ParseAddress(host))
		}
	}

	if c.ProxyProtocol > 0 && c.ProxyProtocol <= 2 {
		errors.PrintDeprecatedFeatureWarning(`"proxyProtocol" in Freedom`, `"proxy-protocol" in "streamSettings.finalmask.tcp"`)
	}

	firewall := c.Firewall
	if c.FinalRules != nil {
		errors.PrintDeprecatedFeatureWarning("finalRules", "firewall")
		if firewall == nil {
			firewall = c.FinalRules
		}
	}
	for _, r := range firewall {
		rule, err := r.Build()
		if err != nil {
			return nil, err
		}
		config.Firewall = append(config.Firewall, rule)
	}

	return config, nil
}

func ParseNoise(noise *Noise) (*freedom.Noise, error) {
	var err error
	NConfig := new(freedom.Noise)
	noise.Packet = strings.TrimSpace(noise.Packet)

	switch noise.Type {
	case "rand":
		min, max, err := ParseRangeString(noise.Packet)
		if err != nil {
			return nil, errors.New("invalid value for rand Length").Base(err)
		}
		NConfig.LengthMin = uint64(min)
		NConfig.LengthMax = uint64(max)
		if NConfig.LengthMin == 0 {
			return nil, errors.New("rand lengthMin or lengthMax cannot be 0")
		}

	case "str":
		// user input string
		NConfig.Packet = []byte(noise.Packet)

	case "hex":
		// user input hex
		NConfig.Packet, err = hex.DecodeString(noise.Packet)
		if err != nil {
			return nil, errors.New("Invalid hex string").Base(err)
		}

	case "base64":
		// user input base64
		NConfig.Packet, err = base64.RawURLEncoding.DecodeString(strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(noise.Packet))
		if err != nil {
			return nil, errors.New("Invalid base64 string").Base(err)
		}

	default:
		return nil, errors.New("Invalid packet, only rand/str/hex/base64 are supported")
	}

	if noise.Delay != nil {
		NConfig.DelayMin = uint64(noise.Delay.From)
		NConfig.DelayMax = uint64(noise.Delay.To)
	}

	if noise.Count != nil {
		NConfig.CountMin = uint64(noise.Count.From)
		NConfig.CountMax = uint64(noise.Count.To)
	}

	switch strings.ToLower(noise.ApplyTo) {
	case "", "ip", "all":
		NConfig.ApplyTo = "ip"
	case "ipv4":
		NConfig.ApplyTo = "ipv4"
	case "ipv6":
		NConfig.ApplyTo = "ipv6"
	default:
		return nil, errors.New("Invalid applyTo, only ip/ipv4/ipv6 are supported")
	}
	return NConfig, nil
}

func (c *FreedomFirewallConfig) Build() (*freedom.FirewallConfig, error) {
	rule := &freedom.FirewallConfig{}

	switch strings.ToLower(c.Action) {
	case "allow":
		rule.Action = freedom.RuleAction_Allow
	case "block":
		rule.Action = freedom.RuleAction_Block
	default:
		return nil, errors.New("unknown action: ", c.Action)
	}

	if c.Network != nil {
		rule.Networks = c.Network.Build()
	}

	if c.Port != nil {
		rule.PortList = c.Port.Build()
	}

	if c.IP != nil {
		rules, err := geodata.ParseIPRules(*c.IP)
		if err != nil {
			return nil, err
		}
		rule.Ip = rules
	}

	if c.BlockDelay != nil {
		errors.PrintDeprecatedFeatureWarning("firewall.blockDelay", "firewall.delay")
		c.Delay = c.BlockDelay
	}

	if rule.Action != freedom.RuleAction_Block {
		if c.Delay != nil || c.LogLevel != "" || c.Reply != nil {
			return nil, errors.New("delay, logLevel and reply are only supported for firewall action block")
		}
		return rule, nil
	}

	if c.Delay != nil {
		rule.Delay = &freedom.Range{
			Min: uint64(c.Delay.From),
			Max: uint64(c.Delay.To),
		}
	}

	if c.Reply != nil {
		reply, err := c.Reply.Build()
		if err != nil {
			return nil, err
		}
		rule.Reply = reply
	}

	switch strings.ToLower(c.LogLevel) {
	case "", "info":
		rule.LogLevel = log.Severity_Info.Enum()
	case "none":
		rule.LogLevel = log.Severity_Unknown.Enum()
	case "debug":
		rule.LogLevel = log.Severity_Debug.Enum()
	case "warning":
		rule.LogLevel = log.Severity_Warning.Enum()
	case "error":
		rule.LogLevel = log.Severity_Error.Enum()
	default:
		return nil, errors.New("unknown firewall.logLevel: ", c.LogLevel)
	}

	return rule, nil
}
