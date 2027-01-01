package cozyplane

import (
	"context"
	"net"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	"k8s.io/client-go/rest"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/responder"
)

func init() { plugin.Register(name, setup) }

// Replaced in tests.
var (
	nodeAddresses = func(node string) ([]string, error) {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, err
		}
		return responder.NodeAddresses(context.Background(), cfg, node)
	}
	watch = func(ctx context.Context, domain string) (responder.State, string, error) {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return nil, "", err
		}
		return responder.Watch(ctx, cfg, domain)
	}
	tenantAPIAbsent = func() (bool, error) {
		cfg, err := rest.InClusterConfig()
		if err != nil {
			return false, err
		}
		cfg.Timeout = 3 * time.Second
		return responder.TenantAPIAbsent(cfg)
	}
)

type config struct {
	listen []string // addresses to serve on
	node   string   // node on whose InternalIPs to serve instead
	domain string   // cluster domain, detected if empty
	ready  string   // path of the readiness socket
}

// parse reads
//
//	cozyplane {
//	    node NAME | listen ADDRESS[,ADDRESS]
//	    domain CLUSTER-DOMAIN
//	    ready SOCKET
//	}
func parse(c *caddy.Controller) (config, error) {
	var cfg config
	for c.Next() {
		if len(c.RemainingArgs()) > 0 {
			return cfg, c.ArgErr()
		}
		for c.NextBlock() {
			key, args := c.Val(), c.RemainingArgs()
			if len(args) != 1 {
				return cfg, c.ArgErr()
			}
			switch key {
			case "listen":
				for _, a := range strings.Split(args[0], ",") {
					if net.ParseIP(a) == nil {
						return cfg, c.Errf("%q is not an IP address", a)
					}
					cfg.listen = append(cfg.listen, a)
				}
			case "node":
				cfg.node = args[0]
			case "domain":
				cfg.domain = args[0]
			case "ready":
				cfg.ready = args[0]
			default:
				return cfg, c.Errf("unknown property %q", key)
			}
		}
	}
	if (len(cfg.listen) == 0) == (cfg.node == "") {
		return cfg, c.Err("one of node and listen is required")
	}
	return cfg, nil
}

func setup(c *caddy.Controller) error {
	cfg, err := parse(c)
	if err != nil {
		return plugin.Error(name, err)
	}

	if cfg.node != "" {
		if cfg.listen, err = nodeAddresses(cfg.node); err != nil {
			return plugin.Error(name, err)
		}
	}

	p := &Cozyplane{vpcs: map[sdnv1alpha1.VPCRef]*tenant{}}
	ctx, cancel := context.WithCancel(context.Background())
	c.OnStartup(func() error {
		ready := &readiness{noVPCs: tenantAPIAbsent}
		if cfg.ready != "" {
			if err := ready.listen(ctx, cfg.ready); err != nil {
				return plugin.Error(name, err)
			}
		}
		state, domain, err := watch(ctx, cfg.domain)
		if err != nil {
			return plugin.Error(name, err)
		}
		p.resolver = &responder.Resolver{Domain: domain, State: state}
		ready.serving.Store(true)
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case now := <-t.C:
					p.expire(now)
				case <-ctx.Done():
					return
				}
			}
		}()
		return nil
	})
	c.OnShutdown(func() error { cancel(); return nil })

	dc := dnsserver.GetConfig(c)
	dc.ListenHosts = cfg.listen
	dc.AddPlugin(func(next plugin.Handler) plugin.Handler {
		p.Next = next
		return p
	})
	return nil
}
