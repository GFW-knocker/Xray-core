package internet

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
)

const (
	maxHops = 30
	// fewer means that something near answers for the server
	minHops = 4

	hopsLifetime = 30 * time.Minute
	hopsRetry    = 5 * time.Second
	// how often failed connections may cause a new measurement
	hopsRenew   = 30 * time.Second
	hopsTimeout = 3 * time.Second
	hopsGrace   = 150 * time.Millisecond
)

// Hops is how many hops away a server is from a local address. The connections to
// that server share it.
type Hops struct {
	src     net.IP
	remote  *net.TCPAddr
	sockopt *SocketConfig

	mu       chan struct{} // held while measuring
	hops     int
	err      error
	measured time.Time
}

var (
	hopsAccess  sync.Mutex
	hopsEntries = map[string]*Hops{}
)

// HopsTo returns the entry for remote as seen from src, which may be nil. sockopt is
// for the connections that measure it.
func HopsTo(src net.IP, remote *net.TCPAddr, sockopt *SocketConfig) *Hops {
	key := fmt.Sprint(src, " ", remote, " ", sockopt.GetInterface(), " ", sockopt.GetMark())
	hopsAccess.Lock()
	defer hopsAccess.Unlock()
	h := hopsEntries[key]
	if h == nil {
		if len(hopsEntries) > 1000 {
			clear(hopsEntries)
		}
		h = &Hops{src: src, remote: remote, sockopt: sockopt, mu: make(chan struct{}, 1)}
		hopsEntries[key] = h
	}
	return h
}

// Get returns the hops to the server, and measures them if they are not known.
func (h *Hops) Get(ctx context.Context) (int, error) {
	return h.get(ctx, h.probe)
}

func (h *Hops) get(ctx context.Context, probe func(ctx context.Context, ttl int) bool) (int, error) {
	select {
	case h.mu <- struct{}{}:
		defer func() { <-h.mu }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	lifetime := hopsLifetime
	if h.err != nil {
		lifetime = hopsRetry
	}
	if h.measured.IsZero() || time.Since(h.measured) >= lifetime {
		hops, err := searchHops(ctx, probe)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		h.err, h.measured = err, time.Now()
		if err == nil {
			h.hops = hops
		}
	}
	if h.hops == 0 {
		return 0, h.err
	}
	return h.hops, nil // the last known, if it can't be measured now
}

// Renew makes the next Get measure again, but not all the time.
func (h *Hops) Renew() {
	select {
	case h.mu <- struct{}{}:
		defer func() { <-h.mu }()
	default:
		return
	}
	if time.Since(h.measured) > hopsRenew {
		h.measured = time.Time{}
	}
}

// Reached tells that a packet with ttl got to the server.
func (h *Hops) Reached(ttl int) {
	select {
	case h.mu <- struct{}{}:
		defer func() { <-h.mu }()
	default:
		return
	}
	if h.hops > ttl && ttl >= minHops {
		h.hops = ttl
	}
}

// probe reports whether a connection with ttl gets to the server.
func (h *Hops) probe(ctx context.Context, ttl int) bool {
	ipv6 := h.remote.IP.To4() == nil
	conn, err := DialTCPControlled(ctx, h.src, h.remote.String(), h.sockopt, func(fd uintptr) error {
		return SetTTL(fd, ipv6, ttl)
	})
	if err != nil {
		return false
	}
	if tcp, ok := conn.(*net.TCPConn); ok {
		tcp.SetLinger(0)
	}
	conn.Close()
	return true
}

// searchHops finds the lowest TTL that probe succeeds with: first among the even
// ones, then just below what it has, until nothing lower succeeds.
func searchHops(ctx context.Context, probe func(ctx context.Context, ttl int) bool) (int, error) {
	var even []int
	for ttl := 2; ttl <= maxHops; ttl += 2 {
		even = append(even, ttl)
	}
	hops := lowestTTL(ctx, even, probe)
	if hops == 0 {
		hops = lowestTTL(ctx, even, probe)
	}
	if hops == 0 {
		return 0, errors.New("can't measure the hops to the server")
	}
	for hops >= minHops {
		ttls := []int{hops, hops}
		for ttl := hops - 1; ttl >= max(minHops-1, hops-3); ttl-- {
			ttls = append(ttls, ttl, ttl)
		}
		lower := lowestTTL(ctx, ttls, probe)
		if lower == 0 || lower == hops {
			break
		}
		next := hops - 1
		hops = lower
		if lower == next {
			break // the one below had its chance too
		}
	}
	if hops < minHops {
		return 0, errors.New("something ", hops, " hops away answers for the server")
	}
	return hops, nil
}

// lowestTTL probes with all ttls at once and returns the lowest that succeeds, or 0.
func lowestTTL(ctx context.Context, ttls []int, probe func(ctx context.Context, ttl int) bool) int {
	ctx, cancel := context.WithTimeout(ctx, hopsTimeout)
	defer cancel()
	start := time.Now()
	results := make(chan int, len(ttls))
	for _, ttl := range ttls {
		go func() {
			if !probe(ctx, ttl) {
				ttl = 0
			}
			results <- ttl
		}()
	}
	lowest := 0
	var late <-chan time.Time
	for range ttls {
		select {
		case ttl := <-results:
			if ttl == 0 {
				continue
			}
			if lowest == 0 {
				// the others take about as long, if they succeed
				late = time.After(max(hopsGrace, time.Since(start)/2))
			}
			if lowest == 0 || ttl < lowest {
				lowest = ttl
			}
		case <-late:
			return lowest
		}
	}
	return lowest
}
