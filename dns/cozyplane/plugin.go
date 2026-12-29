// Package cozyplane is the CoreDNS plugin that gives each VPC its own view of DNS (docs/vpc-dns.md).
package cozyplane

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/cache"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/request"
	"github.com/miekg/dns"

	sdnv1alpha1 "github.com/lllamnyp/cozyplane/api/sdn/v1alpha1"
	"github.com/lllamnyp/cozyplane/internal/responder"
)

// Directives is the plugin order of cozyplane-dns.
var Directives = []string{"metadata", "bufsize", "bind", "ready", "health", "prometheus", "errors", "log", "cozyplane", "forward"}

const (
	name = "cozyplane"

	// maxInflight bounds the queries of one VPC waiting for an upstream.
	maxInflight = 256
	// idleAfter is how long an unused VPC keeps its cache; no entry lives longer.
	idleAfter = time.Hour
)

// Cozyplane answers cluster names for the querying pod's VPC and passes other names on through that VPC's cache.
type Cozyplane struct {
	Next     plugin.Handler
	resolver *responder.Resolver

	mu   sync.Mutex
	vpcs map[sdnv1alpha1.VPCRef]*tenant
}

// tenant is what one VPC does not share with the others.
type tenant struct {
	cache    *cache.Cache
	lastUsed time.Time
}

func (c *Cozyplane) Name() string { return name }

// ServeDNS implements plugin.Handler.
func (c *Cozyplane) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if len(r.Question) != 1 {
		return dns.RcodeRefused, nil
	}
	port := c.port(w, r)
	if port == nil {
		return dns.RcodeRefused, nil
	}
	if m := c.resolver.Answer(r, port); m != nil {
		state := request.Request{W: w, Req: r}
		state.SizeAndDo(m)
		return dns.RcodeSuccess, w.WriteMsg(state.Scrub(m))
	}
	return c.tenant(port.Spec.VPCRef, time.Now()).cache.ServeDNS(ctx, w, r)
}

// Metadata implements metadata.Provider.
func (c *Cozyplane) Metadata(ctx context.Context, state request.Request) context.Context {
	metadata.SetValueFunc(ctx, name+"/vpc", func() string {
		if port := c.port(state.W, state.Req); port != nil {
			return port.Spec.VPCRef.Namespace + "/" + port.Spec.VPCRef.Name
		}
		return ""
	})
	return ctx
}

// port identifies the querying pod by its fabric address, the source the datapath gave the query.
func (c *Cozyplane) port(w dns.ResponseWriter, r *dns.Msg) *sdnv1alpha1.Port {
	state := request.Request{W: w, Req: r}
	return c.resolver.State.PortByFabricIP(state.IP())
}

func (c *Cozyplane) tenant(vpc sdnv1alpha1.VPCRef, now time.Time) *tenant {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.vpcs[vpc]
	if t == nil {
		t = &tenant{cache: cache.New()}
		t.cache.Next = &limiter{next: c.Next}
		c.vpcs[vpc] = t
	}
	t.lastUsed = now
	return t
}

// expire drops the caches of VPCs that have not queried for idleAfter.
func (c *Cozyplane) expire(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for vpc, t := range c.vpcs {
		if now.Sub(t.lastUsed) > idleAfter {
			delete(c.vpcs, vpc)
		}
	}
}

// limiter refuses a VPC's queries beyond maxInflight, behind its cache.
type limiter struct {
	next     plugin.Handler
	inflight atomic.Int64
}

func (l *limiter) Name() string { return name }

func (l *limiter) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	defer l.inflight.Add(-1)
	if l.inflight.Add(1) > maxInflight {
		return dns.RcodeRefused, nil
	}
	return plugin.NextOrFailure(name, l.next, ctx, w, r)
}
