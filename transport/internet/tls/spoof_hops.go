package tls

import (
	"context"
	"sync"
	"time"

	"github.com/GFW-knocker/Xray-core/common/errors"
	"github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

const (
	maxHops = 30
	// fewer means that something near answers for the server
	minHops = 4

	hopsLifetime = 30 * time.Minute
	hopsRetry    = 30 * time.Second
	hopsTimeout  = 3 * time.Second
	hopsGrace    = 150 * time.Millisecond
)

// hopsEntry is what is known about one server from one local address.
type hopsEntry struct {
	sync.Mutex // held while measuring
	hops       int
	err        error
	measured   time.Time
}

var (
	hopsAccess  sync.Mutex
	hopsEntries = map[string]*hopsEntry{}
)

func (c *spoofConn) hopsEntry() *hopsEntry {
	key := c.RemoteAddr().String()
	if addr, ok := c.LocalAddr().(*net.TCPAddr); ok {
		key = addr.IP.String() + " " + key
	}
	hopsAccess.Lock()
	defer hopsAccess.Unlock()
	entry := hopsEntries[key]
	if entry == nil {
		if len(hopsEntries) > 1000 {
			clear(hopsEntries)
		}
		entry = &hopsEntry{}
		hopsEntries[key] = entry
	}
	return entry
}

// hops returns how many hops away the server is.
func (c *spoofConn) hops() (int, error) {
	entry := c.hopsEntry()
	entry.Lock()
	defer entry.Unlock()
	lifetime := hopsLifetime
	if entry.err != nil {
		lifetime = hopsRetry
	}
	if !entry.measured.IsZero() && time.Since(entry.measured) < lifetime {
		return entry.hops, entry.err
	}
	hops, err := searchHops(c.ctx, c.probe)
	if c.ctx.Err() != nil {
		return 0, c.ctx.Err()
	}
	entry.hops, entry.err, entry.measured = hops, err, time.Now()
	return hops, err
}

// failed makes the next connection measure again, but not all the time.
func (c *spoofConn) failed() {
	if c.opt.Method != SpoofDecoy || c.opt.Ttl != 0 {
		return
	}
	entry := c.hopsEntry()
	if !entry.TryLock() {
		return
	}
	defer entry.Unlock()
	if time.Since(entry.measured) > hopsRetry {
		entry.measured = time.Time{}
	}
}

// probe reports whether a connection with ttl gets to the server.
func (c *spoofConn) probe(ctx context.Context, ttl int) bool {
	var src net.IP
	if addr, ok := c.LocalAddr().(*net.TCPAddr); ok {
		src = addr.IP
	}
	ipv6 := c.isIPv6()
	conn, err := internet.DialTCPControlled(ctx, src, c.RemoteAddr().String(), c.sockopt, func(fd uintptr) error {
		return setTTL(fd, ipv6, ttl)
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
// ones, then just below.
func searchHops(ctx context.Context, probe func(ctx context.Context, ttl int) bool) (int, error) {
	var even []int
	for ttl := 2; ttl <= maxHops; ttl += 2 {
		even = append(even, ttl)
	}
	hops := lowestTTL(ctx, even, probe)
	if hops == 0 {
		return 0, errors.New("can't measure the hops to the server")
	}
	if hops >= minHops {
		hops = lowestTTL(ctx, []int{hops - 1, hops - 1, hops}, probe)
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
