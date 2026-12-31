package freedom

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/GFW-knocker/Xray-core/app/policy"
	proxyman "github.com/GFW-knocker/Xray-core/app/proxyman/outbound"
	"github.com/GFW-knocker/Xray-core/app/stats"
	"github.com/GFW-knocker/Xray-core/common"
	"github.com/GFW-knocker/Xray-core/common/buf"
	"github.com/GFW-knocker/Xray-core/common/dice"
	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/geodata"
	"github.com/GFW-knocker/Xray-core/common/log"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/platform"
	"github.com/GFW-knocker/Xray-core/common/retry"
	"github.com/GFW-knocker/Xray-core/common/session"
	"github.com/GFW-knocker/Xray-core/common/signal"
	"github.com/GFW-knocker/Xray-core/common/task"
	"github.com/GFW-knocker/Xray-core/common/utils"
	"github.com/GFW-knocker/Xray-core/core/runtime"
	"github.com/GFW-knocker/Xray-core/proxy"
	"github.com/GFW-knocker/Xray-core/transport/internet"
	"github.com/GFW-knocker/Xray-core/transport/internet/stat"
)

var (
	useSplice               atomic.Bool
	allNetworks             [8]bool
	defaultBlockPrivateRule *Firewall
	defaultBlockAllRule     *Firewall
)

var http403response = http.Response{
	StatusCode: 403,
	ProtoMajor: 1,
	ProtoMinor: 1,
	Header: http.Header{
		"Connection":    {"close"},
		"Cache-Control": {"max-age=3600, public"},
	},
}

func reloadEnvSettings() error {
	const defaultFlagValue = "NOT_DEFINED_AT_ALL"
	value := platform.NewEnvFlag(platform.UseFreedomSplice).GetValue(func() string { return defaultFlagValue })
	enabled := false
	switch value {
	case defaultFlagValue, "auto", "enable":
		enabled = true
	}
	useSplice.Store(enabled)
	return nil
}

func New(ctx context.Context, config *Config) (*Handler, error) {
	parent := proxyman.FromContext(ctx)
	instance := runtime.MustFromContext(ctx)
	streamSettings := parent.StreamSettings
	h := &Handler{parent: parent}
	if streamSettings != nil && streamSettings.SocketSettings != nil {
		h.resolveStrategy = streamSettings.SocketSettings.DomainStrategy
		h.usesDialerProxy = len(streamSettings.SocketSettings.DialerProxy) > 0
	}
	if err := h.Init(config, instance.Policy); err != nil {
		return nil, err
	}
	return h, nil
}

func init() {
	platform.RegisterEnvReload(reloadEnvSettings)

	for i := range allNetworks {
		allNetworks[i] = true
	}

	defaultBlockPrivateRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		ip:       geodata.GetPrivateIPMatcher(),
		logLevel: log.Severity_Warning.Enum(),
	}

	defaultBlockAllRule = &Firewall{
		action:   RuleAction_Block,
		network:  allNetworks,
		logLevel: log.Severity_Warning.Enum(),
	}
}

type Firewall struct {
	action   RuleAction
	network  [8]bool
	port     net.MemoryPortList
	ip       geodata.IPMatcher
	delay    *Range
	logLevel *log.Severity
	reply    []byte
}

// Handler handles Freedom connections.
type Handler struct {
	parent          *proxyman.Handler
	policyManager   *policy.Instance
	config          *Config
	firewall        []*Firewall
	resolveStrategy internet.DomainStrategy
	usesDialerProxy bool
}

func buildRule(config *FirewallConfig) (*Firewall, error) {
	rule := &Firewall{
		action:   config.GetAction(),
		delay:    config.GetDelay(),
		logLevel: config.LogLevel,
	}

	if config.Reply != nil {
		switch config.Reply.Type {
		case "", "none":
		case "http":
			var data bytes.Buffer
			common.Must(http403response.Write(&data))
			rule.reply = data.Bytes()
		case "custom":
			rule.reply = config.Reply.CustomResponseData
		default:
			return nil, errors.New("unknown firewall reply: " + config.Reply.Type)
		}
	}

	if len(config.Networks) == 0 {
		rule.network = allNetworks
	} else {
		for _, network := range config.Networks {
			rule.network[int(network)] = true
		}
	}

	if config.PortList != nil {
		rule.port = net.PortListFromProto(config.PortList)
	}

	if len(config.Ip) > 0 {
		matcher, err := geodata.IPReg.BuildIPMatcher(config.Ip)
		if err != nil {
			return nil, err
		}
		rule.ip = matcher
	}

	return rule, nil
}

func (r *Firewall) matchNetwork(network net.Network) bool {
	return r.network[int(network)]
}

func (r *Firewall) matchPort(port net.Port) bool {
	if len(r.port) == 0 {
		return true
	}
	return r.port.Contains(port)
}

func (r *Firewall) matchIP(addr net.Address) bool {
	if r.ip == nil {
		return true
	}
	return addr != nil && addr.Family().IsIP() && r.ip.Match(addr.IP())
}

func (r *Firewall) Apply(network net.Network, address net.Address, port net.Port) bool {
	if !r.matchNetwork(network) {
		return false
	}
	if !r.matchPort(port) {
		return false
	}
	return r.matchIP(address)
}

func getDefaultRule(inbound *session.Inbound) *Firewall {
	if inbound == nil {
		return nil
	}
	switch inbound.Name {
	case "vless-reverse", "mvless-reverse":
		return defaultBlockAllRule
	case "vless", "mvless", "vmess", "trojan", "hysteria", "wireguard", "masque":
		return defaultBlockPrivateRule
	default:
		if strings.HasPrefix(inbound.Name, "shadowsocks") {
			return defaultBlockPrivateRule
		}
	}
	return nil
}

func (h *Handler) matchRule(network net.Network, address net.Address, port net.Port, defaultRule *Firewall) *Firewall {
	for _, rule := range h.firewall {
		if rule.Apply(network, address, port) {
			return rule
		}
	}
	if defaultRule != nil && defaultRule.Apply(network, address, port) {
		return defaultRule
	}
	return nil
}

// Init initializes the Handler with necessary parameters.
func (h *Handler) Init(config *Config, pm *policy.Instance) error {
	h.config = config
	h.policyManager = pm
	if h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply
		if len(config.Firewall) > 0 {
			errors.LogWarning(context.Background(), `The "firewall" setting is ignored when "sockopt.dialerProxy" is set, since freedom is not the final outbound.`)
		}
		return nil
	}
	h.firewall = make([]*Firewall, 0, len(config.Firewall))
	for _, rc := range config.Firewall {
		rule, err := buildRule(rc)
		if err != nil {
			return errors.New("failed to build firewall rule").Base(err)
		}
		h.firewall = append(h.firewall, rule)
	}
	return nil
}

func (h *Handler) policy() policy.Session {
	p := h.policyManager.ForLevel(h.config.UserLevel)
	return p
}

func (r *Firewall) blockDuration() time.Duration {
	min := uint64(30)
	max := uint64(90)
	if r.delay != nil {
		min = r.delay.Min
		max = r.delay.Max
	}
	span := max - min
	if max < min {
		span = min - max
	}
	return time.Duration(min+uint64(dice.Roll(int(span+1)))) * time.Second
}

func (r *Firewall) log(ctx context.Context, msg ...interface{}) {
	level := log.Severity_Info
	if r.logLevel != nil {
		level = *r.logLevel
	}
	switch level {
	case log.Severity_Debug:
		errors.LogDebug(ctx, msg...)
	case log.Severity_Info:
		errors.LogInfo(ctx, msg...)
	case log.Severity_Warning:
		errors.LogWarning(ctx, msg...)
	case log.Severity_Error:
		errors.LogError(ctx, msg...)
	}
}

func (h *Handler) blackhole(ctx context.Context, input buf.Reader, output buf.Writer, rule *Firewall, dest *net.Destination) error {
	delay := rule.blockDuration()
	rule.log(ctx, "target blocked by a firewall rule: ", *dest, ", blackholing connection for ", delay)
	defer common.Close(output)
	if len(rule.reply) > 0 {
		mbc := buf.MultiBufferContainer{}
		common.Must2(mbc.Write(rule.reply))
		output.WriteMultiBuffer(mbc.MultiBuffer)
		// Sleep a little here to make sure the reply is sent to client.
		time.Sleep(time.Second)
	}
	done := make(chan struct{})
	go func() { // a DispatchLink inbound's reader ignores Interrupt, so don't wait for this copy
		_ = buf.Copy(input, buf.Discard)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(delay):
		common.Interrupt(input)
		common.Interrupt(output)
		rule.log(ctx, "closed blackholed connection to blocked target: ", *dest)
	}
	return nil
}

func isValidAddress(addr *net.IPOrDomain) bool {
	if addr == nil {
		return false
	}

	a := addr.AsAddress()
	return a != net.AnyIP && a != net.AnyIPv6
}

func (h *Handler) Name() string {
	return "freedom"
}

// Process implements proxy.Outbound.
func (h *Handler) Process(ctx context.Context, link *buf.Link) error {
	ob := session.OutboundFromContext(ctx)
	if !ob.Target.IsValid() {
		return errors.New("target not specified.")
	}

	if !h.usesDialerProxy && len(h.firewall) > 0 {
		rule := h.firewall[0]
		if rule.action == RuleAction_Block && rule.network == allNetworks && len(rule.port) == 0 && rule.ip == nil {
			return h.blackhole(ctx, link.Reader, link.Writer, rule, &ob.Target)
		}
	}
	inbound := session.InboundFromContext(ctx)
	var defaultRule *Firewall
	if !h.usesDialerProxy { // freedom is not the final outbound, firewall does not apply (and the domain is not resolved)
		defaultRule = getDefaultRule(inbound)
	}

	destination := ob.Target
	origTargetAddr := ob.OriginalTarget.Address
	if origTargetAddr == nil {
		origTargetAddr = ob.Target.Address
	}
	outGateway := ob.Gateway
	UDPOverride := net.UDPDestination(nil, 0)
	if h.config.DestinationOverride != nil {
		server := h.config.DestinationOverride.Server
		if isValidAddress(server.Address) {
			destination.Address = server.Address.AsAddress()
			UDPOverride.Address = destination.Address
		}
		if server.Port != 0 {
			destination.Port = net.Port(server.Port)
			UDPOverride.Port = destination.Port
		}
	}

	if h.resolveStrategy.HasStrategy() && session.SkipDNSResolveFromContext(ctx) {
		errors.LogInfo(ctx, "DNS-origin connection to ", destination, " may recursively resolve with sockopt.domainStrategy ", h.resolveStrategy)
	}

	input := link.Reader
	output := link.Writer

	var conn stat.Connection
	var blockedDest *net.Destination
	var blockedRule *Firewall
	err := retry.ExponentialBackoff(5, 100).On(func() error {
		if destination.Address.Family().IsDomain() {
			if defaultRule != nil || len(h.firewall) > 0 {
				if strategy := h.resolveStrategy; strategy.HasStrategy() {
					ips, err := internet.LookupForIP(ctx, destination.Address.Domain(), strategy, outGateway)
					if err != nil { // non-force may still dial with system DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", destination.Address.Domain())
						if strategy.ForceIP() {
							return err // retry
						}
					}
					for _, ip := range ips {
						if addr := net.IPAddress(ip); addr != nil {
							if rule := h.matchRule(destination.Network, addr, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								blockedDest = &destination
								blockedDest.Address = addr
								blockedRule = rule
								return nil
							}
						}
					}
				} else {
					addrs, err := net.DefaultResolver.LookupIPAddr(ctx, destination.Address.Domain())
					if err != nil { // dialer may retry DNS
						errors.LogInfoInner(ctx, err, "failed to get IP address for domain ", destination.Address.Domain())
					}
					for _, addr := range addrs {
						if ipAddr := net.IPAddress(addr.IP); ipAddr != nil {
							if rule := h.matchRule(destination.Network, ipAddr, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
								blockedDest = &destination
								blockedDest.Address = ipAddr
								blockedRule = rule
								return nil
							}
						}
					}
				}
			}
		} else {
			if rule := h.matchRule(destination.Network, destination.Address, destination.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
				blockedDest = &destination
				blockedRule = rule
				return nil
			}
		}

		var rawConn stat.Connection
		var err error
		if destination.Network == net.Network_UDP {
			rawConn, err = h.parent.StreamSettings.FinalMask.DialUDP(ctx, destination)
		} else {
			rawConn, err = h.parent.Transport.Dial(ctx, destination)
		}
		if err != nil {
			return err
		}

		conn = h.parent.WrapStatConn(rawConn)
		return nil
	})
	if err != nil {
		return errors.New("failed to open connection to ", destination).Base(err)
	}
	if blockedDest != nil {
		return h.blackhole(ctx, input, output, blockedRule, blockedDest)
	}
	if destination.Address.Family().IsDomain() && (defaultRule != nil || len(h.firewall) > 0) {
		// pre-check may fail or dialer may select another IP
		remoteDest := net.DestinationFromAddr(conn.RemoteAddr())
		if rule := h.matchRule(remoteDest.Network, remoteDest.Address, remoteDest.Port, defaultRule); rule != nil && rule.action == RuleAction_Block {
			conn.Close()
			return h.blackhole(ctx, input, output, rule, &remoteDest)
		}
	}

	defer conn.Close()
	errors.LogInfo(ctx, "connection opened to ", destination, ", local endpoint ", conn.LocalAddr(), ", remote endpoint ", conn.RemoteAddr())

	plcy := h.policy()
	ctx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(ctx, cancel, plcy.Timeouts.ConnectionIdle)

	var rewriter *hostRewriter
	if destination.Network == net.Network_TCP && h.config.Fragment.GetFakeHost2() {
		rewriter = newHostRewriter(ctx, conn, h.config.Fragment)
	}

	requestDone := func() error {
		defer timer.SetTimeout(plcy.Timeouts.DownlinkOnly)

		var writer buf.Writer
		if destination.Network == net.Network_TCP {
			if rewriter != nil {
				writer = rewriter
			} else if h.config.Fragment != nil {
				errors.LogDebug(ctx, "FRAGMENT", h.config.Fragment.PacketsFrom, h.config.Fragment.PacketsTo, h.config.Fragment.LengthMin, h.config.Fragment.LengthMax,
					h.config.Fragment.IntervalMin, h.config.Fragment.IntervalMax, h.config.Fragment.MaxSplitMin, h.config.Fragment.MaxSplitMax,
					"emptyRecordMinor", h.config.Fragment.EmptyRecordMinor)
				writer = buf.NewWriter(&FragmentWriter{
					fragment: h.config.Fragment,
					writer:   conn,
				})
			} else {
				writer = buf.NewWriter(conn)
			}
		} else {
			writer = NewPacketWriter(ctx, conn, h, defaultRule, UDPOverride, destination, outGateway)
			if h.config.Noises != nil {
				errors.LogDebug(ctx, "NOISE", h.config.Noises)
				writer = &NoisePacketWriter{
					Writer:         writer,
					noises:         h.config.Noises,
					noiseKeepAlive: h.config.NoiseKeepAlive,
					firstWrite:     true,
					UDPOverride:    UDPOverride,
					remoteAddr:     net.DestinationFromAddr(conn.RemoteAddr()).Address,
				}
			}
		}

		if err := buf.Copy(input, writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process request").Base(err)
		}
		if rewriter != nil {
			return rewriter.Flush()
		}

		return nil
	}

	responseDone := func() error {
		defer timer.SetTimeout(plcy.Timeouts.UplinkOnly)
		if rewriter != nil {
			mb, err := rewriter.ReadFirst()
			if err != nil {
				return errors.New("failed to process response").Base(err)
			}
			if !mb.IsEmpty() {
				timer.Update()
				if err := output.WriteMultiBuffer(mb); err != nil {
					return errors.New("failed to process response").Base(err)
				}
			}
		}
		if destination.Network == net.Network_TCP && useSplice.Load() && proxy.IsRAWTransportWithoutSecurity(conn) { // it would be tls conn in special use case of MITM, we need to let link handle traffic
			return proxy.CopyRawConnIfExist(ctx, conn, output, timer)
		}
		var reader buf.Reader
		if destination.Network == net.Network_TCP {
			reader = buf.NewReader(conn)
		} else {
			reader = NewPacketReader(conn, h, defaultRule, UDPOverride, destination)
		}
		if err := buf.Copy(reader, output, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to process response").Base(err)
		}
		return nil
	}

	if err := task.Run(ctx, requestDone, task.OnSuccess(responseDone, task.Close(output))); err != nil {
		return errors.New("connection ends").Base(err)
	}

	return nil
}

func NewPacketReader(conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination) buf.Reader {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.ReadCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		isOverridden := false
		if UDPOverride.Address != nil || UDPOverride.Port != 0 {
			isOverridden = true
		}

		return &PacketReader{
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			IsOverridden:      isOverridden,
			InitUnchangedAddr: DialDest.Address,
			InitChangedAddr:   net.DestinationFromAddr(conn.RemoteAddr()).Address,
		}
	}
	return &buf.PacketReader{Reader: conn}
}

type PacketReader struct {
	*net.PacketConnWrapper
	stats.Counter
	Handler           *Handler
	DefaultRule       *Firewall
	IsOverridden      bool
	InitUnchangedAddr net.Address
	InitChangedAddr   net.Address
}

func (r *PacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	b := buf.New()
	b.Resize(0, buf.Size)
	for {
		n, d, err := r.PacketConnWrapper.ReadFrom(b.Bytes())
		if err != nil {
			b.Release()
			return nil, err
		}
		udpAddr := d.(*net.UDPAddr)
		sourceAddr := net.IPAddress(udpAddr.IP)
		if rule := r.Handler.matchRule(net.Network_UDP, sourceAddr, net.Port(udpAddr.Port), r.DefaultRule); rule != nil && rule.action == RuleAction_Block {
			continue
		}
		b.Resize(0, int32(n))

		// if udp dest addr is changed, we are unable to get the correct src addr
		// so we don't attach src info to udp packet, break cone behavior, assuming the dial dest is the expected scr addr
		if !r.IsOverridden {
			if r.InitChangedAddr == sourceAddr {
				sourceAddr = r.InitUnchangedAddr
			}
			b.UDP = &net.Destination{
				Address: sourceAddr,
				Port:    net.Port(udpAddr.Port),
				Network: net.Network_UDP,
			}
		}
		if r.Counter != nil {
			r.Counter.Add(int64(n))
		}
		return buf.MultiBuffer{b}, nil
	}
}

// DialDest means the dial target used in the dialer when creating conn
func NewPacketWriter(ctx context.Context, conn net.Conn, h *Handler, defaultRule *Firewall, UDPOverride net.Destination, DialDest net.Destination, outGateway net.Address) buf.Writer {
	iConn := conn
	statConn, ok := iConn.(*stat.CounterConnection)
	if ok {
		iConn = statConn.Connection
	}
	var counter stats.Counter
	if statConn != nil {
		counter = statConn.WriteCounter
	}
	if c, ok := iConn.(*net.PacketConnWrapper); ok {
		// If DialDest is a domain, it will be resolved in dialer
		// check this behavior and add it to map
		resolvedUDPAddr := &utils.TypedSyncMap[string, net.Address]{}
		if DialDest.Address.Family().IsDomain() {
			resolvedUDPAddr.Store(DialDest.Address.Domain(), net.DestinationFromAddr(conn.RemoteAddr()).Address)
		}
		return &PacketWriter{
			ctx:               ctx,
			PacketConnWrapper: c,
			Counter:           counter,
			Handler:           h,
			DefaultRule:       defaultRule,
			UDPOverride:       UDPOverride,
			ResolvedUDPAddr:   resolvedUDPAddr,
			OutGateway:        outGateway,
		}
	}
	return &buf.SequentialWriter{Writer: conn}
}

type PacketWriter struct {
	ctx context.Context
	*net.PacketConnWrapper
	stats.Counter
	*Handler
	DefaultRule *Firewall
	UDPOverride net.Destination

	// Dest of udp packets might be a domain, we will resolve them to IP
	// But resolver will return a random one if the domain has many IPs
	// Resulting in these packets being sent to many different IPs randomly
	// So, cache and keep the resolve result
	ResolvedUDPAddr *utils.TypedSyncMap[string, net.Address]
	OutGateway      net.Address
}

func (w *PacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for {
		mb2, b := buf.SplitFirst(mb)
		mb = mb2
		if b == nil {
			break
		}
		var n int
		var err error
		if b.UDP != nil {
			if w.UDPOverride.Address != nil {
				b.UDP.Address = w.UDPOverride.Address
			}
			if w.UDPOverride.Port != 0 {
				b.UDP.Port = w.UDPOverride.Port
			}
			if b.UDP.Address.Family().IsDomain() {
				if ip, ok := w.ResolvedUDPAddr.Load(b.UDP.Address.Domain()); ok {
					b.UDP.Address = ip
				} else {
					shouldUseSystemResolver := true
					if strategy := w.Handler.resolveStrategy; strategy.HasStrategy() {
						ips, err := internet.LookupForIP(w.ctx, b.UDP.Address.Domain(), strategy, w.OutGateway)
						if err != nil {
							// drop packet if resolve failed when forceIP
							if strategy.ForceIP() {
								b.Release()
								continue
							}
						} else {
							ip = net.IPAddress(ips[dice.Roll(len(ips))])
							shouldUseSystemResolver = false
						}
					}
					if shouldUseSystemResolver {
						udpAddr, err := net.ResolveUDPAddr("udp", b.UDP.NetAddr())
						if err != nil {
							b.Release()
							continue
						} else {
							ip = net.IPAddress(udpAddr.IP)
						}
					}
					if ip != nil {
						b.UDP.Address, _ = w.ResolvedUDPAddr.LoadOrStore(b.UDP.Address.Domain(), ip)
					}
				}
			}
			if rule := w.matchRule(net.Network_UDP, b.UDP.Address, b.UDP.Port, w.DefaultRule); rule != nil && rule.action == RuleAction_Block {
				b.Release()
				continue
			}
			destAddr := b.UDP.RawNetAddr()
			if destAddr == nil {
				b.Release()
				continue
			}
			n, err = w.PacketConnWrapper.WriteTo(b.Bytes(), destAddr)
		} else {
			n, err = w.PacketConnWrapper.Write(b.Bytes())
		}
		b.Release()
		if err != nil {
			buf.ReleaseMulti(mb)
			return err
		}
		if w.Counter != nil {
			w.Counter.Add(int64(n))
		}
	}
	return nil
}

type NoisePacketWriter struct {
	buf.Writer
	noises         []*Noise
	noiseKeepAlive uint32
	firstWrite     bool
	UDPOverride    net.Destination
	remoteAddr     net.Address
	stopChan       chan struct{} // Channel to stop the keepalive goroutine
	ticker         *time.Ticker  // Ticker for periodic noise
	stopOnce       sync.Once     // Guards stopChan against a double close
}

// MultiBuffer writer with Noise before first packet
func (w *NoisePacketWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.firstWrite {
		w.firstWrite = false
		// Do not send Noise for dns requests(just to be safe)
		if w.UDPOverride.Port == 53 {
			return w.Writer.WriteMultiBuffer(mb)
		}

		if w.remoteAddr.Family().IsDomain() {
			panic("impossible, remoteAddr is always IP")
		}

		// Send initial noise
		if err := w.sendNoise(); err != nil {
			return err
		}

		// Start keepalive goroutine
		if w.noiseKeepAlive > 0 {
			w.stopChan = make(chan struct{})
			w.ticker = time.NewTicker(time.Duration(w.noiseKeepAlive) * time.Second)
			go w.keepNoiseAlive()
		}

	}
	return w.Writer.WriteMultiBuffer(mb)
}

func (w *NoisePacketWriter) sendNoise() error {
	var noise []byte
	var err error
	var count int64
	var delay time.Duration

	for _, n := range w.noises {
		switch n.ApplyTo {
		case "ipv4":
			if w.remoteAddr.Family().IsIPv6() {
				continue
			}
		case "ipv6":
			if w.remoteAddr.Family().IsIPv4() {
				continue
			}
		case "ip":
		default:
			return errors.New("unreachable, applyTo is ip/ipv4/ipv6, got: ", n.ApplyTo)
		}

		// User input string or base64 encoded string
		if n.Packet != nil {
			noise = n.Packet
		} else {
			// Random noise
			noise, err = GenerateRandomBytes(randBetween(int64(n.LengthMin), int64(n.LengthMax)))
		}
		if err != nil {
			return err
		}

		count = randBetween(int64(n.CountMin), int64(n.CountMax))
		if count < 1 {
			count = 1
		} else if count > 100 {
			count = 100
		}

		if n.DelayMin != 0 || n.DelayMax != 0 {
			delay = time.Duration(randBetween(int64(n.DelayMin), int64(n.DelayMax))) * time.Millisecond
		} else {
			delay = time.Duration(0)
		}

		for range count {
			if err := w.Writer.WriteMultiBuffer(buf.MultiBuffer{buf.FromBytes(noise)}); err != nil {
				return err
			}
			if delay > 0 {
				time.Sleep(delay)
			}
		}

	}
	return nil
}

func (w *NoisePacketWriter) keepNoiseAlive() {
	defer w.ticker.Stop()
	for {
		select {
		case <-w.ticker.C:
			if err := w.sendNoise(); err != nil {
				errors.LogInfoInner(context.Background(), err, "noise keepalive stopped")
				return
			}
		case <-w.stopChan:
			return
		}
	}
}

// Close implements io.Closer
func (w *NoisePacketWriter) Close() error {
	w.stopOnce.Do(func() {
		if w.stopChan != nil {
			close(w.stopChan)
		}
	})
	if closer, ok := w.Writer.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type FragmentWriter struct {
	fragment *Fragment
	writer   io.Writer
	count    uint64
}

var re = regexp.MustCompile("(?i)(\r\nHost:.*\r\n)")

// fragmentBufferSlack is spare room added to both TLS-fragmentation scratch
// buffers so they are never sized to an exact fit.
const fragmentBufferSlack = 256

func (f *FragmentWriter) Write(b []byte) (int, error) {
	f.count++

	if f.fragment.FakeHost {

		if f.count < 500 {
			if len(b) >= 5 {
				if (b[0] == 'P' && b[1] == 'O' && b[2] == 'S' && b[3] == 'T' && b[4] == ' ') ||
					(b[0] == 'G' && b[1] == 'E' && b[2] == 'T' && b[3] == ' ') {

					firstMatch := re.FindSubmatch(b)
					if len(firstMatch) > 1 {
						var new_b []byte
						old_h := firstMatch[1]
						new_h := []byte("\r\n" + f.fragment.Host1Header + f.fragment.Host1Domain + string(old_h) + f.fragment.Host2Header + f.fragment.Host2Domain + "\r\n")
						new_b = bytes.Replace(b, old_h, new_h, 1)
						return f.writer.Write(new_b)
					}
				}
			}
		}
		return f.writer.Write(b)
	}

	if f.fragment.PacketsFrom == 0 && f.fragment.PacketsTo == 1 {
		if f.count != 1 || len(b) <= 5 || b[0] != 22 {
			return f.writer.Write(b)
		}
		recordLen := 5 + ((int(b[3]) << 8) | int(b[4]))
		if len(b) < recordLen { // maybe already fragmented somehow
			return f.writer.Write(b)
		}
		data := b[5:recordLen]

		// A fragment can never be longer than the record being split, so the
		// per-record scratch buffer only has to cover the largest slice the
		// loop below can actually cut. LengthMin/LengthMax are ordered and
		// capped at 65535 by the config parser, so both convert cleanly here.
		maxPayload := int64(f.fragment.LengthMax)
		if maxPayload > int64(len(data)) {
			maxPayload = int64(len(data))
		}
		if maxPayload < 1 {
			maxPayload = 1
		}

		// Every fragment but the last carries at least LengthMin bytes, which
		// caps how many records this record can ever be cut into. The clamp
		// also keeps the division below safe.
		minPayload := int64(f.fragment.LengthMin)
		if minPayload < 1 {
			minPayload = 1
		}
		maxRecords := (int64(len(data)) + minPayload - 1) / minPayload

		nQueue := randBetween(int64(f.fragment.BatchMin), int64(f.fragment.BatchMax))
		if nQueue < 0 {
			nQueue = 0
		}
		// Batching more records than the data can be cut into is meaningless,
		// and clamping here keeps the sizing arithmetic below in range however
		// large "batch" is configured.
		if nQueue > maxRecords {
			nQueue = maxRecords
		}

		// The queue holds at most nQueue+1 records, and can never hold more
		// than the whole record plus one 5-byte header per fragment. That
		// second bound is what stops a large "batch" from allocating a large
		// buffer.
		queueCap := int64(len(data)) + 5*maxRecords
		if batchCap := (nQueue + 1) * (5 + maxPayload); batchCap < queueCap {
			queueCap = batchCap
		}

		// Both bounds above are exact, but getting one wrong is a panic on a
		// hot path, so neither buffer is sized to a tight fit: the queue gets
		// room for a whole extra maximum-size record on top of its bound, and
		// both get a fixed pad beyond that.
		buf := make([]byte, 5+maxPayload+fragmentBufferSlack)
		queue := make([]byte, queueCap+5+maxPayload+fragmentBufferSlack+5)
		n_queue := int(nQueue)
		L_queue := 0
		c_queue := 0

		if minor := f.fragment.EmptyRecordMinor; minor != 0 {
			copy(queue, []byte{22, 3, byte(minor), 0, 0})
			L_queue = 5
		}
		for from := 0; ; {
			to := from + int(randBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
			if to > len(data) {
				to = len(data)
			}
			copy(buf[:3], b)
			copy(buf[5:], data[from:to])
			l := to - from
			from = to
			buf[3] = byte(l >> 8)
			buf[4] = byte(l)

			if c_queue < n_queue {
				if l > 0 {
					copy(queue[L_queue:], buf[:5+l])
					L_queue = L_queue + 5 + l
				}
				c_queue = c_queue + 1
			} else {
				if l > 0 {
					copy(queue[L_queue:], buf[:5+l])
					L_queue = L_queue + 5 + l
				}

				if L_queue > 0 {
					_, err := f.writer.Write(queue[:L_queue])
					time.Sleep(time.Duration(randBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax))) * time.Millisecond)
					if err != nil {
						return 0, err
					}
				}

				L_queue = 0
				c_queue = 0

			}

			if from == len(data) {
				if L_queue > 0 {
					_, err := f.writer.Write(queue[:L_queue])
					time.Sleep(time.Duration(randBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax))) * time.Millisecond)
					L_queue = 0
					c_queue = 0

					if err != nil {
						return 0, err
					}
				}
				if len(b) > recordLen {
					n, err := f.writer.Write(b[recordLen:])
					if err != nil {
						return recordLen + n, err
					}
				}
				return len(b), nil
			}
		}

	}

	if f.fragment.PacketsFrom != 0 && (f.count < f.fragment.PacketsFrom || f.count > f.fragment.PacketsTo) {
		return f.writer.Write(b)
	}
	for from := 0; ; {
		to := from + int(randBetween(int64(f.fragment.LengthMin), int64(f.fragment.LengthMax)))
		if to > len(b) {
			to = len(b)
		}
		n, err := f.writer.Write(b[from:to])
		from += n
		time.Sleep(time.Duration(randBetween(int64(f.fragment.IntervalMin), int64(f.fragment.IntervalMax))) * time.Millisecond)
		if err != nil {
			return from, err
		}
		if from >= len(b) {
			return from, nil
		}
	}
}

func randBetween(left int64, right int64) int64 {
	if left > right {
		left, right = right, left
	}
	if left == right {
		return left
	}
	bigInt, _ := rand.Int(rand.Reader, big.NewInt(right-left+1))
	return left + bigInt.Int64()
}

func GenerateRandomBytes(n int64) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	// Note that err == nil only if we read len(b) bytes.
	if err != nil {
		return nil, err
	}

	return b, nil
}
