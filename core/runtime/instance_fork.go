package runtime

import (
	"context"

	"github.com/GFW-knocker/Xray-core/app/dns/types"
	"github.com/GFW-knocker/Xray-core/app/outbound"
	"github.com/GFW-knocker/Xray-core/transport/internet"
)

// GFW-knocker: see transport/internet/dialer_fork.go.
func init() {
	internet.ServicesFromContext = func(ctx context.Context) (dns.Client, outbound.Manager) {
		if s := FromContext(ctx); s != nil && s.Outbound != nil {
			return s.DNS, s.Outbound
		}
		return nil, nil
	}
}
