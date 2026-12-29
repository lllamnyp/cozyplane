package cozyplane

import (
	"context"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"k8s.io/client-go/rest"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/responder"
)

func init() { plugin.Register(name, setup) }

// watch is replaced in tests.
var watch = func(ctx context.Context, domain string) (responder.State, string, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, "", err
	}
	return responder.Watch(ctx, cfg, domain)
}

// setup parses "cozyplane [CLUSTER-DOMAIN]"; the domain is detected when omitted.
func setup(c *caddy.Controller) error {
	var domain string
	for c.Next() {
		args := c.RemainingArgs()
		if len(args) > 1 || c.NextBlock() {
			return plugin.Error(name, c.ArgErr())
		}
		if len(args) == 1 {
			domain = args[0]
		}
	}

	p := &Cozyplane{vpcs: map[sdnv1alpha1.VPCRef]*tenant{}}
	ctx, cancel := context.WithCancel(context.Background())
	c.OnStartup(func() error {
		state, domain, err := watch(ctx, domain)
		if err != nil {
			return plugin.Error(name, err)
		}
		p.resolver = &responder.Resolver{Domain: domain, State: state}
		go func() {
			for t := time.NewTicker(time.Minute); ; {
				select {
				case now := <-t.C:
					p.expire(now)
				case <-ctx.Done():
					t.Stop()
					return
				}
			}
		}()
		return nil
	})
	c.OnShutdown(func() error { cancel(); return nil })

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		p.Next = next
		return p
	})
	return nil
}
