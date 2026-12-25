package dns

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GFW-knocker/Xray-core/app/dns/types"
	"github.com/GFW-knocker/Xray-core/common/net"
	"golang.org/x/net/dns/dnsmessage"
)

// lossyServer never gets an answer to its first query.
type lossyServer struct {
	cache   *CacheController
	queries atomic.Int32
}

func (s *lossyServer) getCacheController() *CacheController { return s.cache }

func (s *lossyServer) sendQuery(_ context.Context, _ chan<- error, fqdn string, _ dns.IPOption) {
	if s.queries.Add(1) == 1 {
		return
	}
	go s.cache.updateRecord(&dnsRequest{reqType: dnsmessage.TypeA, domain: fqdn, start: time.Now()}, &IPRecord{
		IP: []net.IP{{127, 0, 0, 1}}, Expire: time.Now().Add(time.Minute), RCode: dnsmessage.RCodeSuccess,
	})
}

// A retry after a timeout sends a new query instead of waiting for the lost one.
func TestRetryAfterLostQuery(t *testing.T) {
	server := &lossyServer{cache: NewCacheController("lossy", false, false, 0)}
	lookup := func(timeout time.Duration) ([]net.IP, error) {
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		defer cancel()
		ips, _, err := queryIP(ctx, server, "example.com", dns.IPOption{IPv4Enable: true})
		return ips, err
	}
	if _, err := lookup(200 * time.Millisecond); err == nil {
		t.Fatal("an unanswered query succeeded")
	}
	start := time.Now()
	ips, err := lookup(2 * time.Second)
	if err != nil || len(ips) != 1 {
		t.Fatalf("retry: %v, %v after %v, %d queries sent", ips, err, time.Since(start), server.queries.Load())
	}
}
